//! `toshi-aead-v1`: a SQLite VFS that seals every byte SQLite writes to a database, its WAL and
//! its rollback journal, so nothing on disk holds a page in the clear.
//!
//! A file is a 48-byte header, `TSVFS001`, a 32-byte random salt and 8 zero bytes, then sealed
//! blocks. SQLite sees a plain file cut into 4096-byte logical blocks; block `n` is stored at
//! `48 + n * 4138` as a fresh 24-byte nonce and the XChaCha20-Poly1305 ciphertext and tag of
//! `[valid length: u16 le][4096 bytes]`. The valid length is 4096 in every block but the last,
//! where it ends the file, so the file's length is exact and authenticated with its bytes. Each
//! file seals under its own key, `SHA-256("toshi.sqlite.vfs/1" || master key || salt)`, and each
//! block's associated data is the length-prefixed `["toshi.sqlite.vfs/1", salt, n as u64 le]`, so a
//! block moved to another place or another file fails to open. A block that fails to open fails
//! the read (`SQLITE_IOERR_AUTH`): nothing reads around it.
//!
//! The VFS is registered once, under [`VFS_NAME`], beside the default VFS, never as the default;
//! it wraps that VFS, which does the I/O, the locks, the syncs and the WAL index. A database's
//! master key is registered for its path with [`register_key`] while it is open; its WAL (`-wal`)
//! and rollback journal (`-journal`) use the same key. A named file with no key fails to open
//! (`SQLITE_CANTOPEN`). Temporary files, the ones SQLite makes for sorts, sub-journals and
//! `VACUUM`, seal under a random key of their own that lives only as long as the file. The WAL
//! index (`-shm`) holds no page content and is the wrapped VFS's own. Memory-mapped I/O is off:
//! the VFS has no `xFetch`, and it answers `SQLITE_FCNTL_MMAP_SIZE` with 0.
//!
//! In this process a file's readers share and its writers exclude each other per path, so a read
//! never sees a block half rewritten. Another process's rewrite can tear a read of a block it
//! shares with SQLite's untouched bytes; a block that fails to open is read again, up to four
//! times, before the read fails. Dropping whole trailing blocks is not detected here; SQLite's
//! own header checks see most of it.

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Once, PoisonError, RwLock, Weak};

mod aead;
mod blocks;
mod io;
#[cfg(test)]
mod tests;

use blocks::{File, REAL_OFFSET, State};
use io::{METHODS, close_real, real_of};

use libsqlite3_sys as ffi;

/// The name the VFS is registered under when opening a SQLite connection.
pub const VFS_NAME: &str = "toshi-aead-v1";

/// [`VFS_NAME`] as SQLite reads it.
const VFS_NAME_C: &CStr = c"toshi-aead-v1";

/// A database's master key (32 bytes, zeroed on drop).
pub use aead::Key;

// ---- Keys and per-path locks ----

/// The master keys registered for open databases, by canonical path. The newest registration for a
/// path is the one in use; each guard removes its own.
#[derive(Default)]
struct Keys {
    next: u64,
    by_path: HashMap<PathBuf, Vec<(u64, Key)>>,
}

static KEYS: LazyLock<Mutex<Keys>> = LazyLock::new(Mutex::default);

/// Each stored file's lock, by canonical path, held while any of its handles is open.
static LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<RwLock<()>>>>> = LazyLock::new(Mutex::default);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps a database's master key registered with the VFS; dropping it removes the key, so the
/// database, its WAL and its journal no longer open. Drop it only after every connection to the
/// database has closed.
#[derive(Debug)]
#[must_use = "the key is removed when the guard drops"]
pub struct VfsKeyGuard {
    path: PathBuf,
    id: u64,
}

impl Drop for VfsKeyGuard {
    fn drop(&mut self) {
        let mut keys = lock(&KEYS);
        if let Some(entries) = keys.by_path.get_mut(&self.path) {
            entries.retain(|(id, _)| *id != self.id);
            if entries.is_empty() {
                keys.by_path.remove(&self.path);
            }
        }
    }
}

/// Register `key` as the master key of the database at `db_path` (and its WAL and journal) until
/// the guard drops, and register the VFS itself the first time.
pub fn register_key(db_path: &Path, key: Key) -> VfsKeyGuard {
    register_vfs();
    let path = canonical(db_path);
    let mut keys = lock(&KEYS);
    keys.next += 1;
    let id = keys.next;
    keys.by_path
        .entry(path.clone())
        .or_default()
        .push((id, key));
    VfsKeyGuard { path, id }
}

/// The key registered for the database at `db`.
fn key_for(db: &Path) -> Option<Key> {
    lock(&KEYS)
        .by_path
        .get(&canonical(db))
        .and_then(|entries| entries.last())
        .map(|(_, key)| key.clone())
}

/// The lock of the stored file at `path`, shared by every handle open on it in this process.
fn lock_for(path: &Path) -> Arc<RwLock<()>> {
    let mut locks = lock(&LOCKS);
    locks.retain(|_, held| held.strong_count() > 0);
    if let Some(held) = locks.get(path).and_then(Weak::upgrade) {
        return held;
    }
    let fresh = Arc::new(RwLock::new(()));
    locks.insert(path.to_path_buf(), Arc::downgrade(&fresh));
    fresh
}

/// `path` as SQLite names it once it resolves it: absolute, with its links followed, or its
/// directory's when the file doesn't exist yet.
fn canonical(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(found) = std::fs::canonicalize(&absolute) {
        return found;
    }
    match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|parent| parent.join(name))
            .unwrap_or(absolute),
        _ => absolute,
    }
}

// ---- The VFS's callbacks ----

/// Run a callback's body, and answer `fail` if it panics: no panic crosses into SQLite.
pub(crate) fn guarded(fail: c_int, body: impl FnOnce() -> c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fail)
}

/// The VFS this one wraps.
///
/// # Safety
/// `vfs` is this VFS.
#[allow(unsafe_code)]
unsafe fn wrapped(vfs: *mut ffi::sqlite3_vfs) -> *mut ffi::sqlite3_vfs {
    // SAFETY: the caller passes this VFS, whose app data is the wrapped VFS.
    unsafe { (*vfs).pAppData.cast() }
}

/// The master key and lock path of the file SQLite asks for, or `None` when it must not open: a
/// named file whose database has no key, or a kind of file this VFS doesn't keep.
///
/// # Safety
/// `name` is null or a C string.
#[allow(unsafe_code)]
unsafe fn key_of(name: *const c_char, flags: c_int) -> Option<(Key, Option<PathBuf>)> {
    let temporary = ffi::SQLITE_OPEN_TEMP_DB
        | ffi::SQLITE_OPEN_TEMP_JOURNAL
        | ffi::SQLITE_OPEN_SUBJOURNAL
        | ffi::SQLITE_OPEN_TRANSIENT_DB;
    if name.is_null() || flags & temporary != 0 {
        return aead::generate_key().ok().map(|key| (key, None));
    }
    // SAFETY: the caller's C string.
    let name = unsafe { CStr::from_ptr(name) }.to_str().ok()?;
    let db = if flags & ffi::SQLITE_OPEN_MAIN_DB != 0 {
        name
    } else if flags & ffi::SQLITE_OPEN_WAL != 0 {
        name.strip_suffix("-wal")?
    } else if flags & ffi::SQLITE_OPEN_MAIN_JOURNAL != 0 {
        name.strip_suffix("-journal")?
    } else {
        return None;
    };
    let key = key_for(Path::new(db))?;
    Some((key, Some(canonical(Path::new(name)))))
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    // SAFETY: SQLite passes a handle of `szOsFile` bytes; until it opens, neither it nor the
    // wrapped one has methods.
    unsafe {
        (*file).pMethods = null();
        (*file.cast::<File>()).state = null_mut();
        (*real_of(file)).pMethods = null();
    }
    guarded(ffi::SQLITE_CANTOPEN, || {
        // SAFETY: this VFS, SQLite's name and flags, and the handle cleared above.
        unsafe {
            let Some((master, lock_path)) = key_of(name, flags) else {
                return ffi::SQLITE_CANTOPEN;
            };
            let base = wrapped(vfs);
            let real = real_of(file);
            let Some(open) = (*base).xOpen else {
                return ffi::SQLITE_CANTOPEN;
            };
            let code = open(base, name, real, flags, out_flags);
            if code != ffi::SQLITE_OK {
                close_real(real);
                return code;
            }
            let lock = match &lock_path {
                Some(path) => lock_for(path),
                None => Arc::new(RwLock::new(())),
            };
            let state = State {
                real,
                master,
                lock,
                sealing: None,
            };
            // A file that isn't this format's fails here, before SQLite reads it.
            let checked = {
                let _shared = state.lock.read().unwrap_or_else(PoisonError::into_inner);
                state.header()
            };
            if let Err(code) = checked {
                close_real(real);
                return code;
            }
            (*file.cast::<File>()).state = Box::into_raw(Box::new(state));
            (*file).pMethods = &METHODS;
            ffi::SQLITE_OK
        }
    })
}

// The rest of the VFS is the wrapped one's.

#[allow(unsafe_code)]
unsafe extern "C" fn x_delete(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    sync_dir: c_int,
) -> c_int {
    guarded(ffi::SQLITE_IOERR_DELETE, || {
        // SAFETY: this VFS; the wrapped one gets SQLite's arguments.
        unsafe {
            let base = wrapped(vfs);
            (*base)
                .xDelete
                .map_or(ffi::SQLITE_IOERR_DELETE, |f| f(base, name, sync_dir))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_access(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    guarded(ffi::SQLITE_IOERR_ACCESS, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base)
                .xAccess
                .map_or(ffi::SQLITE_IOERR_ACCESS, |f| f(base, name, flags, out))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_full_pathname(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    guarded(ffi::SQLITE_CANTOPEN, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base)
                .xFullPathname
                .map_or(ffi::SQLITE_CANTOPEN, |f| f(base, name, size, out))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_dl_open(vfs: *mut ffi::sqlite3_vfs, name: *const c_char) -> *mut c_void {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base).xDlOpen.map_or(null_mut(), |f| f(base, name))
        }
    }))
    .unwrap_or(null_mut())
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_dl_error(vfs: *mut ffi::sqlite3_vfs, size: c_int, out: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            if let Some(f) = (*base).xDlError {
                f(base, size, out);
            }
        }
    }));
}

type DlSym = unsafe extern "C" fn(*mut ffi::sqlite3_vfs, *mut c_void, *const c_char);

#[allow(unsafe_code)]
unsafe extern "C" fn x_dl_sym(
    vfs: *mut ffi::sqlite3_vfs,
    handle: *mut c_void,
    symbol: *const c_char,
) -> Option<DlSym> {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base).xDlSym.and_then(|f| f(base, handle, symbol))
        }
    }))
    .unwrap_or(None)
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_dl_close(vfs: *mut ffi::sqlite3_vfs, handle: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            if let Some(f) = (*base).xDlClose {
                f(base, handle);
            }
        }
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_randomness(
    vfs: *mut ffi::sqlite3_vfs,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    guarded(0, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base).xRandomness.map_or(0, |f| f(base, size, out))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_sleep(vfs: *mut ffi::sqlite3_vfs, micros: c_int) -> c_int {
    guarded(0, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base).xSleep.map_or(0, |f| f(base, micros))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_current_time(vfs: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    guarded(ffi::SQLITE_ERROR, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base)
                .xCurrentTime
                .map_or(ffi::SQLITE_ERROR, |f| f(base, out))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_get_last_error(
    vfs: *mut ffi::sqlite3_vfs,
    size: c_int,
    out: *mut c_char,
) -> c_int {
    guarded(0, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base).xGetLastError.map_or(0, |f| f(base, size, out))
        }
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn x_current_time_int64(vfs: *mut ffi::sqlite3_vfs, out: *mut i64) -> c_int {
    guarded(ffi::SQLITE_ERROR, || {
        // SAFETY: as `x_delete`.
        unsafe {
            let base = wrapped(vfs);
            (*base)
                .xCurrentTimeInt64
                .map_or(ffi::SQLITE_ERROR, |f| f(base, out))
        }
    })
}

/// Register the VFS once, beside the default one it wraps. If SQLite has no default VFS it isn't
/// registered, and a database that names it fails to open.
#[allow(unsafe_code)]
fn register_vfs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: `sqlite3_vfs_find` initialises SQLite and returns the default VFS, which lives
        // as long as the process; the VFS registered here is leaked, so it does too.
        unsafe {
            let base = ffi::sqlite3_vfs_find(null());
            if base.is_null() {
                return;
            }
            let Ok(wrapped_size) = usize::try_from((*base).szOsFile) else {
                return;
            };
            let Ok(size) = c_int::try_from(REAL_OFFSET + wrapped_size) else {
                return;
            };
            let vfs = Box::leak(Box::new(ffi::sqlite3_vfs {
                iVersion: 2,
                szOsFile: size,
                mxPathname: (*base).mxPathname,
                pNext: null_mut(),
                zName: VFS_NAME_C.as_ptr(),
                pAppData: base.cast(),
                xOpen: Some(x_open),
                xDelete: Some(x_delete),
                xAccess: Some(x_access),
                xFullPathname: Some(x_full_pathname),
                xDlOpen: Some(x_dl_open),
                xDlError: Some(x_dl_error),
                xDlSym: Some(x_dl_sym),
                xDlClose: Some(x_dl_close),
                xRandomness: Some(x_randomness),
                xSleep: Some(x_sleep),
                xCurrentTime: Some(x_current_time),
                xGetLastError: Some(x_get_last_error),
                xCurrentTimeInt64: Some(x_current_time_int64),
                xSetSystemCall: None,
                xGetSystemCall: None,
                xNextSystemCall: None,
            }));
            ffi::sqlite3_vfs_register(vfs, 0);
        }
    });
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
