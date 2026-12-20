# toshi-sqlite-aead-vfs

SQLite VFS (`toshi-aead-v1`) that encrypts every byte SQLite writes to a
database, its write-ahead log (`-wal`), and its rollback journal (`-journal`)
using per-block XChaCha20-Poly1305 AEAD.

`libsqlite3-sys` is depended on with `default-features = false` (enabling only
`pkg-config` and `vcpkg`, matching `sqlx-sqlite`) so downstream applications
using `sqlx`, `rusqlite`, or another SQLite binding own whether SQLite is
bundled or system-linked across the single `links = "sqlite3"` dependency.

## Features

- **Full page-level AEAD**: wraps SQLite's default VFS and seals database,
  `-wal`, and `-journal` files with XChaCha20-Poly1305 and length-prefixed
  associated data.
- **No plaintext on disk**: memory-mapped I/O is disabled (`xFetch` is `None`,
  `SQLITE_FCNTL_MMAP_SIZE` returns `0`). Temporary files (sorts, sub-journals,
  `VACUUM`) seal under ephemeral per-file random keys.
- **Fail-closed verification**: unkeyed named databases fail to open
  (`SQLITE_CANTOPEN`), non-matching headers return `SQLITE_NOTADB`, and any
  block authentication failure returns `SQLITE_IOERR_AUTH`.
- **Single-process read/write coordination**: per-path `RwLock` prevents
  in-process readers from observing partially rewritten blocks; cross-process
  torn reads retry up to four times before failing closed.
- **`#![deny(unsafe_code)]`**: `unsafe` is denied at the crate root and
  isolated with `// SAFETY:` comments strictly at the SQLite C-FFI boundary.

## On-Disk Format

Each encrypted file starts with a 48-byte header followed by fixed-size sealed
blocks:

| Region | Size | Contents |
| --- | --- | --- |
| Magic | 8 bytes | `TSVFS001` |
| Salt | 32 bytes | Random per-file salt (regenerated when truncated to 0) |
| Reserved | 8 bytes | Zero bytes |
| Block `n` | 4138 bytes | 24-byte nonce \|\| ciphertext of `[valid_len: u16 LE][4096 bytes]` \|\| 16-byte Poly1305 tag |

- **Per-file key**: `SHA-256("toshi.sqlite.vfs/1" || master_key || salt)`
- **Block AAD**: length-prefixed (`u32 BE || bytes`) `["toshi.sqlite.vfs/1", salt, n as u64 LE]`
- **Valid length**: `4096` for every block except the last, authenticating the
  exact logical file length.
- **WAL index (`-shm`)**: contains no page content and passes through to the
  wrapped VFS.

## Threat Model

- Protects confidentiality and block integrity of database, WAL, and rollback
  journal content at rest against offline inspection, wrong-key opens, bit
  flips, and block reordering or cross-file splicing.
- Does **not** hide file sizes, access timing, or metadata in the `-shm` index.
- Whole trailing block truncation cannot be detected by individual block tags
  alone; SQLite's own header and page-count checks detect most truncations.
- Dropping a `VfsKeyGuard` removes the key registration; keep it alive until
  all connections to that database have closed.

## Usage

Add `toshi-sqlite-aead-vfs` to `Cargo.toml`:

```toml
[dependencies]
toshi-sqlite-aead-vfs = "0.1.0"
```

Register a 32-byte key for a database path before opening it with the
`toshi-aead-v1` VFS:

```rust
use std::path::Path;
use toshi_sqlite_aead_vfs::{Key, VFS_NAME, register_key};

let db_path = Path::new("/path/to/app.db");
let master_key: Key = Key::new([0x42; 32]); // Load from your keystore/CSPRNG.
let _guard = register_key(db_path, master_key);
assert_eq!(VFS_NAME, "toshi-aead-v1");
// Keep `_guard` alive until every SQLite connection to `db_path` has closed.
```

With `sqlx`:

```rust,ignore
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode};
use toshi_sqlite_aead_vfs::{VFS_NAME, register_key};

let _guard = register_key(&db_path, master_key);
let opts = SqliteConnectOptions::new()
    .filename(&db_path)
    .vfs(VFS_NAME)
    .create_if_missing(true)
    .journal_mode(SqliteJournalMode::Wal);
```

With `rusqlite`:

```rust,ignore
use rusqlite::{Connection, OpenFlags};
use toshi_sqlite_aead_vfs::{VFS_NAME, register_key};

let _guard = register_key(&db_path, master_key);
let conn = Connection::open_with_flags_and_vfs(
    &db_path,
    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    VFS_NAME,
)?;
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).