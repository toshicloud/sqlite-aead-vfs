#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_int};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicUsize, Ordering};

use libsqlite3_sys as ffi;
use zeroize::Zeroizing;

use super::{Key, VFS_NAME, VFS_NAME_C, aead, blocks, register_key};

/// Text no SQLite header or page holds by chance.
const CANARY: &str = "plaintextcanary";

/// A dir of this test's own under the system temp dir, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("toshi-vfs-test-{}-{n}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch dir");
        Scratch(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Every file in the dir and its bytes.
    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        std::fs::read_dir(&self.0)
            .expect("the dir")
            .map(|entry| {
                let path = entry.expect("an entry").path();
                let bytes = std::fs::read(&path).expect("a file");
                (path, bytes)
            })
            .collect()
    }

    /// Assert no file in the dir holds the canary, or the header every plain SQLite database
    /// starts with.
    fn assert_no_plaintext(&self) {
        for (path, bytes) in self.files() {
            assert!(
                !contains(&bytes, CANARY.as_bytes()),
                "{} holds the canary",
                path.display()
            );
            assert!(
                !contains(&bytes, b"SQLite format 3"),
                "{} holds a plain header",
                path.display()
            );
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn key(byte: u8) -> Key {
    Zeroizing::new([byte; 32])
}

/// Minimal safe wrapper around `libsqlite3-sys` for standalone end-to-end VFS testing.
struct Db(*mut ffi::sqlite3);

impl Drop for Db {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `sqlite3_open_v2` and is closed once on drop.
            unsafe {
                ffi::sqlite3_close(self.0);
            }
        }
    }
}

struct Stmt(*mut ffi::sqlite3_stmt);

impl Drop for Stmt {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was created by `sqlite3_prepare_v2` and is finalized once on drop.
            unsafe {
                ffi::sqlite3_finalize(self.0);
            }
        }
    }
}

enum Param<'a> {
    Int(i64),
    Text(&'a str),
}

impl Db {
    fn open(file: &Path, journal_mode: &str) -> Result<Db, String> {
        let c_path = CString::new(file.to_str().expect("utf-8 path")).expect("c path");
        let mut raw: *mut ffi::sqlite3 = null_mut();
        // SAFETY: valid C strings and output pointer; SQLite allocates `raw` even on some errors.
        let code = unsafe {
            ffi::sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE,
                VFS_NAME_C.as_ptr(),
            )
        };
        if raw.is_null() {
            return Err(format!("sqlite3_open_v2 returned null (code {code})"));
        }
        let db = Db(raw);
        if code != ffi::SQLITE_OK {
            return Err(db.err_msg(code));
        }
        // SAFETY: valid connection handle.
        unsafe {
            ffi::sqlite3_busy_timeout(db.0, 10_000);
        }
        db.exec(&format!("PRAGMA journal_mode = {journal_mode}"))?;
        Ok(db)
    }

    fn open_with(file: &Path, journal_mode: &str, page_size: u32) -> Result<Db, String> {
        let c_path = CString::new(file.to_str().expect("utf-8 path")).expect("c path");
        let mut raw: *mut ffi::sqlite3 = null_mut();
        // SAFETY: valid C strings and output pointer.
        let code = unsafe {
            ffi::sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE,
                VFS_NAME_C.as_ptr(),
            )
        };
        if raw.is_null() {
            return Err(format!("sqlite3_open_v2 returned null (code {code})"));
        }
        let db = Db(raw);
        if code != ffi::SQLITE_OK {
            return Err(db.err_msg(code));
        }
        // SAFETY: valid connection handle.
        unsafe {
            ffi::sqlite3_busy_timeout(db.0, 10_000);
        }
        db.exec(&format!("PRAGMA page_size = {page_size}"))?;
        db.exec(&format!("PRAGMA journal_mode = {journal_mode}"))?;
        db.exec("PRAGMA temp_store = FILE")?;
        Ok(db)
    }

    fn err_msg(&self, code: c_int) -> String {
        // SAFETY: `self.0` is a live SQLite handle.
        let msg = unsafe { ffi::sqlite3_errmsg(self.0) };
        if msg.is_null() {
            format!("sqlite error {code}")
        } else {
            // SAFETY: `sqlite3_errmsg` returns a valid NUL-terminated UTF-8 string.
            let text = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
            format!("sqlite error {code}: {text}")
        }
    }

    fn exec(&self, sql: &str) -> Result<(), String> {
        let c_sql = CString::new(sql).expect("c sql");
        let mut err: *mut std::ffi::c_char = null_mut();
        // SAFETY: live handle, valid C string, nullable callback/context, output err pointer.
        let code = unsafe { ffi::sqlite3_exec(self.0, c_sql.as_ptr(), None, null_mut(), &mut err) };
        if code == ffi::SQLITE_OK {
            Ok(())
        } else if !err.is_null() {
            // SAFETY: `err` was allocated by SQLite and is freed with `sqlite3_free`.
            let text = unsafe {
                let s = CStr::from_ptr(err).to_string_lossy().into_owned();
                ffi::sqlite3_free(err.cast());
                s
            };
            Err(format!("sqlite error {code}: {text}"))
        } else {
            Err(self.err_msg(code))
        }
    }

    fn prepare(&self, sql: &str) -> Result<Stmt, String> {
        let c_sql = CString::new(sql).expect("c sql");
        let mut stmt: *mut ffi::sqlite3_stmt = null_mut();
        // SAFETY: live handle, valid C string with explicit byte length.
        let code = unsafe {
            ffi::sqlite3_prepare_v2(
                self.0,
                c_sql.as_ptr(),
                c_int::try_from(c_sql.as_bytes_with_nul().len()).expect("sql fits in c_int"),
                &mut stmt,
                null_mut(),
            )
        };
        if code != ffi::SQLITE_OK || stmt.is_null() {
            return Err(self.err_msg(code));
        }
        Ok(Stmt(stmt))
    }

    fn execute(&self, sql: &str, params: &[Param<'_>]) -> Result<(), String> {
        let stmt = self.prepare(sql)?;
        bind_params(&stmt, params, self)?;
        // SAFETY: prepared statement with bound parameters.
        let code = unsafe { ffi::sqlite3_step(stmt.0) };
        if code == ffi::SQLITE_DONE || code == ffi::SQLITE_ROW {
            Ok(())
        } else {
            Err(self.err_msg(code))
        }
    }

    fn query_i64(&self, sql: &str) -> Result<i64, String> {
        let stmt = self.prepare(sql)?;
        // SAFETY: valid prepared statement.
        let code = unsafe { ffi::sqlite3_step(stmt.0) };
        if code != ffi::SQLITE_ROW {
            return Err(self.err_msg(code));
        }
        // SAFETY: step returned `SQLITE_ROW` and column 0 is requested.
        Ok(unsafe { ffi::sqlite3_column_int64(stmt.0, 0) })
    }

    fn query_string(&self, sql: &str) -> Result<String, String> {
        let stmt = self.prepare(sql)?;
        // SAFETY: valid prepared statement.
        let code = unsafe { ffi::sqlite3_step(stmt.0) };
        if code != ffi::SQLITE_ROW {
            return Err(self.err_msg(code));
        }
        // SAFETY: step returned `SQLITE_ROW`.
        Ok(unsafe { column_text(stmt.0, 0) })
    }

    fn query_strings(&self, sql: &str) -> Result<Vec<String>, String> {
        let stmt = self.prepare(sql)?;
        let mut out = Vec::new();
        loop {
            // SAFETY: valid prepared statement.
            let code = unsafe { ffi::sqlite3_step(stmt.0) };
            match code {
                ffi::SQLITE_ROW => {
                    // SAFETY: step returned `SQLITE_ROW`.
                    out.push(unsafe { column_text(stmt.0, 0) });
                }
                ffi::SQLITE_DONE => return Ok(out),
                _ => return Err(self.err_msg(code)),
            }
        }
    }

    fn close(self) -> Result<(), String> {
        let raw = self.0;
        std::mem::forget(self);
        // SAFETY: `raw` is a live handle closed exactly once here.
        let code = unsafe { ffi::sqlite3_close(raw) };
        if code == ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(format!("sqlite3_close failed with code {code}"))
        }
    }
}

fn bind_params(stmt: &Stmt, params: &[Param<'_>], db: &Db) -> Result<(), String> {
    for (idx, param) in params.iter().enumerate() {
        let slot = c_int::try_from(idx + 1).expect("param index");
        // SAFETY: valid prepared statement; `SQLITE_TRANSIENT` copies text before returning.
        let code = unsafe {
            match param {
                Param::Int(value) => ffi::sqlite3_bind_int64(stmt.0, slot, *value),
                Param::Text(text) => ffi::sqlite3_bind_text(
                    stmt.0,
                    slot,
                    text.as_ptr().cast(),
                    c_int::try_from(text.len()).expect("text fits in c_int"),
                    ffi::SQLITE_TRANSIENT(),
                ),
            }
        };
        if code != ffi::SQLITE_OK {
            return Err(db.err_msg(code));
        }
    }
    Ok(())
}

/// # Safety
/// `stmt` must currently sit on `SQLITE_ROW`.
unsafe fn column_text(stmt: *mut ffi::sqlite3_stmt, col: c_int) -> String {
    // SAFETY: caller guarantees `SQLITE_ROW`.
    unsafe {
        let ptr = ffi::sqlite3_column_text(stmt, col);
        let len = usize::try_from(ffi::sqlite3_column_bytes(stmt, col)).expect("non-negative len");
        if ptr.is_null() || len == 0 {
            return String::new();
        }
        let bytes = std::slice::from_raw_parts(ptr, len);
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// An FTS5 table of `rows` rows, each holding the canary, in one transaction.
fn fill(db: &Db, rows: usize) {
    db.exec("CREATE VIRTUAL TABLE IF NOT EXISTS notes USING fts5(body)")
        .expect("an FTS5 table");
    db.exec("BEGIN").expect("begin");
    for row in 0..rows {
        let body = format!(
            "{CANARY} row {row} {}",
            "and some words to fill the page ".repeat(12)
        );
        db.execute("INSERT INTO notes (body) VALUES (?)", &[Param::Text(&body)])
            .expect("a row");
    }
    db.exec("COMMIT").expect("committed");
}

fn matches(db: &Db) -> Result<i64, String> {
    db.query_i64("SELECT count(*) FROM notes WHERE notes MATCH 'plaintextcanary'")
}

fn open_and_count(file: &Path) -> Result<i64, String> {
    let db = Db::open(file, "WAL")?;
    let count = matches(&db);
    let _ = db.close();
    count
}

#[test]
fn an_fts5_database_in_wal_mode_round_trips_and_no_file_holds_its_text() {
    assert_eq!(VFS_NAME, "toshi-aead-v1");
    let dir = Scratch::new("fts5");
    let file = dir.file("notes.db");
    let _key = register_key(&file, key(1));
    let db = Db::open(&file, "WAL").expect("it opens");
    fill(&db, 150);
    assert_eq!(matches(&db).expect("a search"), 150);
    // While it is open the rows sit in the WAL, which the scan reads with the database and the
    // WAL index.
    for name in ["notes.db", "notes.db-wal", "notes.db-shm"] {
        assert!(dir.file(name).is_file(), "{name}");
    }
    assert!(
        std::fs::metadata(dir.file("notes.db-wal"))
            .expect("the WAL")
            .len()
            > 0
    );
    dir.assert_no_plaintext();
    db.close().expect("closed");

    dir.assert_no_plaintext();
    let head = std::fs::read(&file).expect("the database");
    assert_eq!(&head[..8], b"TSVFS001");
    assert_eq!(open_and_count(&file).expect("it opens again"), 150);
}

#[test]
fn a_truncating_checkpoint_leaves_an_empty_wal_and_the_database_keeps_working() {
    let dir = Scratch::new("checkpoint");
    let file = dir.file("notes.db");
    let _key = register_key(&file, key(1));
    let db = Db::open(&file, "WAL").expect("it opens");
    fill(&db, 120);
    db.exec("PRAGMA wal_checkpoint(TRUNCATE)")
        .expect("a checkpoint");
    assert_eq!(
        std::fs::metadata(dir.file("notes.db-wal"))
            .expect("the WAL")
            .len(),
        0
    );
    // A WAL that starts again from nothing gets a new header and keeps working.
    fill(&db, 10);
    assert_eq!(matches(&db).expect("a search"), 130);
    db.close().expect("closed");

    dir.assert_no_plaintext();
    assert_eq!(open_and_count(&file).expect("it opens again"), 130);
}

#[test]
fn a_database_opens_only_under_its_own_key() {
    let dir = Scratch::new("keys");
    let file = dir.file("notes.db");
    {
        let _key = register_key(&file, key(1));
        let db = Db::open(&file, "WAL").expect("it opens");
        fill(&db, 20);
        db.close().expect("closed");
    }
    let before = std::fs::read(&file).expect("the database");

    // No key: the file doesn't open at all. Another key: nothing it reads authenticates.
    assert!(open_and_count(&file).is_err(), "opened with no key");
    {
        let _other = register_key(&file, key(2));
        assert!(open_and_count(&file).is_err(), "opened under another key");
    }
    assert_eq!(
        std::fs::read(&file).expect("the database"),
        before,
        "a refused open wrote nothing"
    );

    // Its own key opens it again.
    let _key = register_key(&file, key(1));
    assert_eq!(open_and_count(&file).expect("its own key"), 20);
}

#[test]
fn one_flipped_byte_anywhere_fails_closed_and_the_restored_file_opens() {
    let dir = Scratch::new("tamper");
    let file = dir.file("notes.db");
    let _key = register_key(&file, key(1));
    let db = Db::open(&file, "WAL").expect("it opens");
    fill(&db, 40);
    db.close().expect("closed");

    let good = std::fs::read(&file).expect("the database");
    assert!(
        !dir.file("notes.db-wal").exists(),
        "a clean close leaves everything in the database"
    );
    let last = good.len() - 1;
    // The magic, the salt, a nonce, a ciphertext byte, the last tag byte.
    for at in [0, 20, 48, 48 + 24 + 100, last] {
        let mut bad = good.clone();
        bad[at] ^= 0x01;
        std::fs::write(&file, &bad).expect("tampered");
        assert!(
            open_and_count(&file).is_err(),
            "byte {at} flipped and it still opened"
        );
        std::fs::write(&file, &good).expect("restored");
        assert_eq!(open_and_count(&file).expect("restored"), 40, "byte {at}");
    }
}

#[test]
fn concurrent_readers_and_writers_share_one_file_at_once() {
    let dir = Scratch::new("pool");
    let file = dir.file("pool.db");
    let _key = register_key(&file, key(3));
    const WRITES: i64 = 5;

    let setup = Db::open(&file, "WAL").expect("setup");
    setup
        .exec("CREATE TABLE t (id INTEGER PRIMARY KEY, writer INTEGER, body TEXT)")
        .expect("a table");
    setup.close().expect("closed");

    let mut handles = Vec::new();
    for writer in 0..2i64 {
        let path = file.clone();
        handles.push(std::thread::spawn(move || {
            let db = Db::open(&path, "WAL").expect("writer open");
            for row in 0..WRITES {
                let body = format!("{CANARY} {writer} {row} {}", "x".repeat(700));
                db.execute(
                    "INSERT INTO t (writer, body) VALUES (?, ?)",
                    &[Param::Int(writer), Param::Text(&body)],
                )
                .expect("a write");
            }
            db.close().expect("writer close");
        }));
    }
    for _ in 0..3 {
        let path = file.clone();
        handles.push(std::thread::spawn(move || {
            let db = Db::open(&path, "WAL").expect("reader open");
            let mut seen = 0i64;
            for _ in 0..WRITES {
                let count = db
                    .query_i64("SELECT count(*) FROM t WHERE length(body) > 700")
                    .expect("a read");
                assert!(count >= seen, "a reader went back from {seen} to {count}");
                seen = count;
                std::thread::yield_now();
            }
            db.close().expect("reader close");
        }));
    }
    for handle in handles {
        handle.join().expect("thread finished");
    }

    let check_db = Db::open(&file, "WAL").expect("check open");
    assert_eq!(
        check_db.query_i64("SELECT count(*) FROM t").unwrap(),
        2 * WRITES
    );
    assert_eq!(
        check_db.query_string("PRAGMA integrity_check").unwrap(),
        "ok"
    );
    dir.assert_no_plaintext();
    check_db.close().expect("check close");
    dir.assert_no_plaintext();
}

#[test]
fn a_rollback_journal_small_pages_temporary_files_and_vacuum_all_go_through_it() {
    const ROWS: usize = 8;
    let dir = Scratch::new("journal");
    let file = dir.file("rollback.db");
    let _key = register_key(&file, key(4));
    // 512-byte pages split blocks, so writes read, change and reseal part of a block, under the
    // rollback journal. File-backed temp storage sends VACUUM's copy, and a sort a tiny cache
    // can't hold, through temporary files. Each row fills a page of its own, so the table spans
    // two blocks; the sort reads every row twice to pass the sorter's ten-page floor, and deleting
    // the last rows leaves VACUUM a file to cut.
    let db = Db::open_with(&file, "DELETE", 512).expect("it opens");
    db.exec("BEGIN").expect("begin");
    db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        .expect("a table");
    for row in 0..ROWS {
        let body = format!("{CANARY} {row:04} {}", "y".repeat(440));
        db.execute("INSERT INTO t (body) VALUES (?)", &[Param::Text(&body)])
            .expect("a row");
    }
    db.exec("COMMIT").expect("committed");
    db.exec("PRAGMA cache_size = 8").expect("a tiny cache");
    let sorted = db
        .query_strings("SELECT body FROM t, (SELECT 1 UNION ALL SELECT 2) ORDER BY random()")
        .expect("a sort");
    assert_eq!(sorted.len(), 2 * ROWS);
    db.exec("PRAGMA cache_size = -2000").expect("a cache");
    db.execute(
        "DELETE FROM t WHERE id > ?",
        &[Param::Int(i64::try_from(ROWS / 2).expect("an id"))],
    )
    .expect("a delete");
    db.exec("VACUUM").expect("a vacuum");
    assert_eq!(db.query_string("PRAGMA integrity_check").unwrap(), "ok");
    dir.assert_no_plaintext();
    db.close().expect("closed");

    dir.assert_no_plaintext();
    let reopened = Db::open_with(&file, "DELETE", 512).expect("it opens again");
    assert_eq!(
        reopened.query_i64("SELECT count(*) FROM t").unwrap(),
        i64::try_from(ROWS / 2).expect("a count")
    );
    reopened.close().expect("closed");
}

#[test]
fn aead_detached_roundtrip_fresh_nonces_and_tamper_rejection() {
    let k: Key = Zeroizing::new([7; aead::KEY_BYTES]);
    let aad = aead::length_prefixed_aad(&[b"ns", b"doc", b"chunk"]);
    let (n1, c1) = aead::seal_detached(&k, &aad, b"hello").expect("seal 1");
    let (n2, c2) = aead::seal_detached(&k, &aad, b"hello").expect("seal 2");
    assert_ne!(n1, n2);
    assert_ne!(c1, c2);
    assert_eq!(
        aead::open_detached(&k, &aad, &n1, &c1)
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"hello"[..])
    );
    assert!(aead::open_detached(&k, &aad, &n1[..12], &c1).is_none());

    let other = aead::generate_key().expect("other key");
    assert!(aead::open_detached(&other, &aad, &n1, &c1).is_none());
    let wrong_aad = aead::length_prefixed_aad(&[b"ns", b"doc", b"other"]);
    assert!(aead::open_detached(&k, &wrong_aad, &n1, &c1).is_none());
    let mut flipped = c1.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(aead::open_detached(&k, &aad, &n1, &flipped).is_none());
}

#[test]
fn length_prefix_separates_boundaries() {
    assert_ne!(
        aead::length_prefixed_aad(&[b"ab", b"c"]),
        aead::length_prefixed_aad(&[b"a", b"bc"])
    );
}

#[test]
fn block_format_constants_and_cross_index_aad_binding() {
    assert_eq!(&blocks::MAGIC, b"TSVFS001");
    assert_eq!(blocks::HEADER, 48);
    assert_eq!(blocks::LOGICAL_BLOCK, 4096);
    assert_eq!(blocks::PHYS_BLOCK, 4138);

    let master = key(9);
    let salt = [0xAA; blocks::SALT_BYTES];
    let fkey = blocks::file_key(&master, &salt);
    let mut data = [0u8; blocks::LOGICAL_BLOCK];
    data[..5].copy_from_slice(b"hello");
    let mut sealed = Vec::new();
    blocks::seal_block(&fkey, &salt, 0, 5, &data, &mut sealed).expect("seal");
    assert_eq!(sealed.len(), blocks::PHYS_BLOCK);
    assert!(blocks::open_block(&fkey, &salt, 0, &sealed).is_some());
    assert!(blocks::open_block(&fkey, &salt, 1, &sealed).is_none());
    let other_salt = [0xBB; blocks::SALT_BYTES];
    assert!(blocks::open_block(&fkey, &other_salt, 0, &sealed).is_none());
    assert_ne!(blocks::block_aad(&salt, 0), blocks::block_aad(&salt, 1));
}
