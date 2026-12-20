//! SQLite `sqlite3_io_methods` callbacks for open sealed files.

#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::ptr::{null, null_mut};
use std::sync::{Arc, PoisonError};

use libsqlite3_sys as ffi;

use super::blocks::{File, REAL_OFFSET, State};
use super::guarded;

/// The wrapped VFS's handle inside ours.
///
/// # Safety
/// `file` is a handle of this VFS's size.
pub(super) unsafe fn real_of(file: *mut ffi::sqlite3_file) -> *mut ffi::sqlite3_file {
    // SAFETY: SQLite allocates `szOsFile` bytes, which hold the wrapped handle at this offset.
    unsafe { file.cast::<u8>().add(REAL_OFFSET).cast() }
}

/// This VFS's state for `file`, while it is open.
///
/// # Safety
/// `file` is a handle this VFS opened, used by one thread at a time, as SQLite does.
unsafe fn state<'a>(file: *mut ffi::sqlite3_file) -> Option<&'a mut State> {
    // SAFETY: the caller's handle; its state is a live box or null.
    unsafe { (*file.cast::<File>()).state.as_mut() }
}

/// Close the wrapped handle, if the wrapped VFS left it open.
///
/// # Safety
/// `real` is a wrapped handle.
pub(super) unsafe fn close_real(real: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: the caller's handle; methods set means it is open.
    unsafe {
        let methods = (*real).pMethods;
        if methods.is_null() {
            return ffi::SQLITE_OK;
        }
        let code = (*methods)
            .xClose
            .map_or(ffi::SQLITE_OK, |close| close(real));
        (*real).pMethods = null();
        code
    }
}

unsafe extern "C" fn x_close(file: *mut ffi::sqlite3_file) -> c_int {
    guarded(ffi::SQLITE_IOERR_CLOSE, || {
        // SAFETY: a handle this VFS opened; its state box is taken once.
        unsafe {
            let own = file.cast::<File>();
            let state = std::mem::replace(&mut (*own).state, null_mut());
            let code = close_real(real_of(file));
            if !state.is_null() {
                drop(Box::from_raw(state));
            }
            code
        }
    })
}

/// Run `body` on `file`'s state, holding its lock shared or exclusive; `fail` when it has none.
///
/// # Safety
/// `file` is a handle this VFS opened.
unsafe fn with_state(
    file: *mut ffi::sqlite3_file,
    exclusive: bool,
    fail: c_int,
    body: impl FnOnce(&mut State) -> c_int,
) -> c_int {
    guarded(fail, || {
        // SAFETY: the caller's handle.
        let Some(state) = (unsafe { state(file) }) else {
            return fail;
        };
        let lock = Arc::clone(&state.lock);
        if exclusive {
            let _only = lock.write().unwrap_or_else(PoisonError::into_inner);
            body(state)
        } else {
            let _shared = lock.read().unwrap_or_else(PoisonError::into_inner);
            body(state)
        }
    })
}

fn code_of(result: Result<(), c_int>) -> c_int {
    result.err().unwrap_or(ffi::SQLITE_OK)
}

unsafe extern "C" fn x_read(
    file: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    let (Ok(len), Ok(at)) = (usize::try_from(amount), u64::try_from(offset)) else {
        return ffi::SQLITE_IOERR_READ;
    };
    if len == 0 {
        // No bytes, and the buffer may be null, so no slice is made of it.
        return ffi::SQLITE_OK;
    }
    // SAFETY: SQLite's handle, and a buffer of `amount` bytes.
    unsafe {
        let buf = std::slice::from_raw_parts_mut(buf.cast::<u8>(), len);
        with_state(file, false, ffi::SQLITE_IOERR_READ, |state| {
            state.read(buf, at)
        })
    }
}

unsafe extern "C" fn x_write(
    file: *mut ffi::sqlite3_file,
    buf: *const c_void,
    amount: c_int,
    offset: i64,
) -> c_int {
    let (Ok(len), Ok(at)) = (usize::try_from(amount), u64::try_from(offset)) else {
        return ffi::SQLITE_IOERR_WRITE;
    };
    if len == 0 {
        // No bytes, and the buffer may be null, so no slice is made of it.
        return ffi::SQLITE_OK;
    }
    // SAFETY: SQLite's handle, and a buffer of `amount` bytes.
    unsafe {
        let data = std::slice::from_raw_parts(buf.cast::<u8>(), len);
        with_state(file, true, ffi::SQLITE_IOERR_WRITE, |state| {
            code_of(state.write(data, at))
        })
    }
}

unsafe extern "C" fn x_truncate(file: *mut ffi::sqlite3_file, size: i64) -> c_int {
    let Ok(size) = u64::try_from(size) else {
        return ffi::SQLITE_IOERR_TRUNCATE;
    };
    // SAFETY: SQLite's handle.
    unsafe {
        with_state(file, true, ffi::SQLITE_IOERR_TRUNCATE, |state| {
            code_of(state.truncate(size))
        })
    }
}

unsafe extern "C" fn x_file_size(file: *mut ffi::sqlite3_file, out: *mut i64) -> c_int {
    // SAFETY: SQLite's handle and a place for the size.
    unsafe {
        with_state(file, false, ffi::SQLITE_IOERR_FSTAT, |state| {
            match state.size() {
                Ok(size) => match i64::try_from(size) {
                    Ok(size) => {
                        *out = size;
                        ffi::SQLITE_OK
                    }
                    Err(_) => ffi::SQLITE_IOERR_FSTAT,
                },
                Err(code) => code,
            }
        })
    }
}

/// Call the wrapped handle's method `pick` returns with `call`, or answer `fail`.
///
/// # Safety
/// `file` is a handle this VFS opened.
unsafe fn pass<F: Copy>(
    file: *mut ffi::sqlite3_file,
    fail: c_int,
    pick: impl FnOnce(&ffi::sqlite3_io_methods) -> Option<F>,
    call: impl FnOnce(F, *mut ffi::sqlite3_file) -> c_int,
) -> c_int {
    guarded(fail, || {
        // SAFETY: the caller's handle, whose wrapped handle is open while it is.
        unsafe {
            let real = real_of(file);
            let methods = (*real).pMethods;
            if methods.is_null() {
                return fail;
            }
            match pick(&*methods) {
                Some(method) => call(method, real),
                None => fail,
            }
        }
    })
}

unsafe extern "C" fn x_sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    // SAFETY: SQLite's handle; the wrapped method gets the wrapped handle.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_FSYNC,
            |m| m.xSync,
            |f, real| f(real, flags),
        )
    }
}

unsafe extern "C" fn x_lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_LOCK,
            |m| m.xLock,
            |f, real| f(real, level),
        )
    }
}

unsafe extern "C" fn x_unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_UNLOCK,
            |m| m.xUnlock,
            |f, real| f(real, level),
        )
    }
}

unsafe extern "C" fn x_check_reserved_lock(file: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_CHECKRESERVEDLOCK,
            |m| m.xCheckReservedLock,
            |f, real| f(real, out),
        )
    }
}

unsafe extern "C" fn x_file_control(
    file: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    match op {
        // No memory map: every read goes through the blocks.
        ffi::SQLITE_FCNTL_MMAP_SIZE => {
            if !arg.is_null() {
                // SAFETY: SQLite passes an `i64` for this op.
                unsafe { *arg.cast::<i64>() = 0 };
            }
            ffi::SQLITE_OK
        }
        // Sizes in the file SQLite sees, which the stored file's don't match: a hint only, so let
        // it go.
        ffi::SQLITE_FCNTL_SIZE_HINT | ffi::SQLITE_FCNTL_CHUNK_SIZE => ffi::SQLITE_OK,
        // SAFETY: as `x_sync`.
        _ => unsafe {
            pass(
                file,
                ffi::SQLITE_NOTFOUND,
                |m| m.xFileControl,
                |f, real| f(real, op, arg),
            )
        },
    }
}

unsafe extern "C" fn x_sector_size(file: *mut ffi::sqlite3_file) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe { pass(file, 4096, |m| m.xSectorSize, |f, real| f(real)) }
}

unsafe extern "C" fn x_device_characteristics(_file: *mut ffi::sqlite3_file) -> c_int {
    // No promise of the real file holds through the blocks. Writing part of a block reseals all of
    // it, so a torn write can damage bytes around the ones written: a WAL frame straddles
    // 4096-byte blocks, so power-safe overwrite is masked out, and the atomic-write and
    // safe-append promises never held.
    0
}

unsafe extern "C" fn x_shm_map(
    file: *mut ffi::sqlite3_file,
    region: c_int,
    size: c_int,
    extend: c_int,
    out: *mut *mut c_void,
) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_SHMMAP,
            |m| m.xShmMap,
            |f, real| f(real, region, size, extend, out),
        )
    }
}

unsafe extern "C" fn x_shm_lock(
    file: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_SHMLOCK,
            |m| m.xShmLock,
            |f, real| f(real, offset, n, flags),
        )
    }
}

unsafe extern "C" fn x_shm_barrier(file: *mut ffi::sqlite3_file) {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_OK,
            |m| m.xShmBarrier,
            |f, real| {
                f(real);
                ffi::SQLITE_OK
            },
        )
    };
}

unsafe extern "C" fn x_shm_unmap(file: *mut ffi::sqlite3_file, delete: c_int) -> c_int {
    // SAFETY: as `x_sync`.
    unsafe {
        pass(
            file,
            ffi::SQLITE_IOERR_SHMMAP,
            |m| m.xShmUnmap,
            |f, real| f(real, delete),
        )
    }
}

/// Version 2: the WAL index's methods, and no memory map.
pub(super) static METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_unlock),
    xCheckReservedLock: Some(x_check_reserved_lock),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: Some(x_shm_map),
    xShmLock: Some(x_shm_lock),
    xShmBarrier: Some(x_shm_barrier),
    xShmUnmap: Some(x_shm_unmap),
    xFetch: None,
    xUnfetch: None,
};
