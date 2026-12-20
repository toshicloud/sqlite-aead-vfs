//! Pure AEAD block codec and per-file encrypted I/O [`State`].

use std::ffi::c_int;
use std::sync::{Arc, RwLock};

use libsqlite3_sys as ffi;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Key, aead};

pub(super) const MAGIC: [u8; 8] = *b"TSVFS001";
pub(super) const SALT_BYTES: usize = 32;
/// The magic, the salt and 8 reserved zero bytes.
pub(super) const HEADER: usize = 48;
/// The bytes of the file SQLite sees that one block holds.
pub(super) const LOGICAL_BLOCK: usize = 4096;
/// A block's plaintext: its valid length, then its bytes.
const PLAIN_BLOCK: usize = 2 + LOGICAL_BLOCK;
const TAG_BYTES: usize = 16;
/// A block as stored: the nonce, the ciphertext and the tag.
pub(super) const PHYS_BLOCK: usize = aead::NONCE_BYTES + PLAIN_BLOCK + TAG_BYTES;
/// The label the per-file key and every block's associated data start with.
const DOMAIN: &[u8] = b"toshi.sqlite.vfs/1";
/// How many times a read that fails to open is tried again before it fails.
const RETRIES: usize = 4;

const LB: u64 = LOGICAL_BLOCK as u64;

/// Where block `index` starts in the stored file.
fn block_at(index: u64) -> u64 {
    HEADER as u64 + index * PHYS_BLOCK as u64
}

// ---- Blocks ----

/// One block's bytes, zero past its valid length.
pub(super) struct Block {
    valid: usize,
    data: Zeroizing<[u8; LOGICAL_BLOCK]>,
}

/// The key a file seals under: the master key bound to the file's salt.
pub(super) fn file_key(master: &Key, salt: &[u8; SALT_BYTES]) -> Key {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(&master[..]);
    hash.update(salt);
    let digest = hash.finalize();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest);
    key
}

pub(super) fn block_aad(salt: &[u8; SALT_BYTES], index: u64) -> Vec<u8> {
    aead::length_prefixed_aad(&[DOMAIN, salt, &index.to_le_bytes()])
}

/// Seal block `index`, the first `valid` bytes of `data`, onto `out`.
pub(super) fn seal_block(
    key: &Key,
    salt: &[u8; SALT_BYTES],
    index: u64,
    valid: usize,
    data: &[u8; LOGICAL_BLOCK],
    out: &mut Vec<u8>,
) -> Result<(), c_int> {
    let valid_len = u16::try_from(valid).map_err(|_| ffi::SQLITE_IOERR_WRITE)?;
    let mut plain = Zeroizing::new([0u8; PLAIN_BLOCK]);
    plain[..2].copy_from_slice(&valid_len.to_le_bytes());
    plain[2..2 + valid].copy_from_slice(&data[..valid]);
    let (nonce, sealed) = aead::seal_detached(key, &block_aad(salt, index), &plain[..])
        .map_err(|_| ffi::SQLITE_IOERR_WRITE)?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(())
}

/// Open block `index`, or `None` when it doesn't authenticate or its valid length is out of range.
pub(super) fn open_block(
    key: &Key,
    salt: &[u8; SALT_BYTES],
    index: u64,
    stored: &[u8],
) -> Option<Block> {
    let (nonce, sealed) = stored.split_at(aead::NONCE_BYTES);
    let plain = aead::open_detached(key, &block_aad(salt, index), nonce, sealed)?;
    if plain.len() != PLAIN_BLOCK {
        return None;
    }
    let valid = usize::from(u16::from_le_bytes([plain[0], plain[1]]));
    if valid == 0 || valid > LOGICAL_BLOCK {
        return None;
    }
    let mut data = Zeroizing::new([0u8; LOGICAL_BLOCK]);
    data[..valid].copy_from_slice(&plain[2..2 + valid]);
    Some(Block { valid, data })
}

/// Which blocks to read: a run of them, or the file's last.
#[derive(Clone, Copy)]
enum Range {
    Span(u64, u64),
    Tail,
}

/// The blocks a read found, from `first`, with the file's salt and block count.
#[derive(Default)]
struct Blocks {
    salt: Option<[u8; SALT_BYTES]>,
    total: u64,
    first: u64,
    opened: Vec<Block>,
}

impl Blocks {
    /// Where the bytes these blocks hold end; the file's length when the last is among them.
    fn end(&self) -> u64 {
        match self.opened.last() {
            Some(last) => (self.first + self.opened.len() as u64 - 1) * LB + last.valid as u64,
            None => 0,
        }
    }
}

/// Run `attempt` until it finds what it reads, at most [`RETRIES`] times again; a read that never
/// opens fails.
fn retry<T>(mut attempt: impl FnMut() -> Result<Option<T>, c_int>) -> Result<T, c_int> {
    for _ in 0..=RETRIES {
        if let Some(found) = attempt()? {
            return Ok(found);
        }
        std::thread::yield_now();
    }
    Err(ffi::SQLITE_IOERR_AUTH)
}

// ---- One open file ----

/// The handle SQLite holds: its own part, then this VFS's state; the wrapped VFS's handle follows
/// in the same allocation, at [`REAL_OFFSET`].
#[repr(C)]
pub(super) struct File {
    pub(super) base: ffi::sqlite3_file,
    pub(super) state: *mut State,
}

pub(super) const REAL_OFFSET: usize = std::mem::size_of::<File>().next_multiple_of(8);

/// What the VFS keeps for one open file.
pub(super) struct State {
    /// The wrapped VFS's handle; open, with its methods set, as long as this is.
    pub(super) real: *mut ffi::sqlite3_file,
    pub(super) master: Key,
    pub(super) lock: Arc<RwLock<()>>,
    /// The last salt read and the key it gives.
    pub(super) sealing: Option<([u8; SALT_BYTES], Key)>,
}

fn c_len(len: usize) -> Result<c_int, c_int> {
    c_int::try_from(len).map_err(|_| ffi::SQLITE_IOERR)
}

fn c_offset(at: u64) -> Result<i64, c_int> {
    i64::try_from(at).map_err(|_| ffi::SQLITE_IOERR)
}

impl State {
    #[allow(unsafe_code)]
    fn io(&self) -> &ffi::sqlite3_io_methods {
        // SAFETY: `real` is a handle the wrapped VFS opened; its methods stay set until `x_close`
        // closes it.
        unsafe { &*(*self.real).pMethods }
    }

    #[allow(unsafe_code)]
    fn real_size(&self) -> Result<u64, c_int> {
        let Some(size_of) = self.io().xFileSize else {
            return Err(ffi::SQLITE_IOERR_FSTAT);
        };
        let mut size: i64 = 0;
        // SAFETY: an open handle and a place for the size.
        let code = unsafe { size_of(self.real, &mut size) };
        if code != ffi::SQLITE_OK {
            return Err(code);
        }
        u64::try_from(size).map_err(|_| ffi::SQLITE_IOERR_FSTAT)
    }

    /// Fill `buf` from `at`; `false` when the file ended first.
    #[allow(unsafe_code)]
    fn real_read(&self, buf: &mut [u8], at: u64) -> Result<bool, c_int> {
        let Some(read) = self.io().xRead else {
            return Err(ffi::SQLITE_IOERR_READ);
        };
        // SAFETY: an open handle and a buffer of the length given.
        let code = unsafe {
            read(
                self.real,
                buf.as_mut_ptr().cast(),
                c_len(buf.len())?,
                c_offset(at)?,
            )
        };
        match code {
            ffi::SQLITE_OK => Ok(true),
            ffi::SQLITE_IOERR_SHORT_READ => Ok(false),
            code => Err(code),
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn real_write(&self, bytes: &[u8], at: u64) -> Result<(), c_int> {
        let Some(write) = self.io().xWrite else {
            return Err(ffi::SQLITE_IOERR_WRITE);
        };
        // SAFETY: an open handle and a buffer of the length given.
        let code = unsafe {
            write(
                self.real,
                bytes.as_ptr().cast(),
                c_len(bytes.len())?,
                c_offset(at)?,
            )
        };
        if code == ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(code)
        }
    }

    #[allow(unsafe_code)]
    fn real_truncate(&self, size: u64) -> Result<(), c_int> {
        let Some(truncate) = self.io().xTruncate else {
            return Err(ffi::SQLITE_IOERR_TRUNCATE);
        };
        // SAFETY: an open handle.
        let code = unsafe { truncate(self.real, c_offset(size)?) };
        if code == ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(code)
        }
    }

    /// The stored file's size and the salt in its header, or no salt while it is empty. A header
    /// that isn't this format's is `SQLITE_NOTADB`.
    pub(super) fn header(&self) -> Result<(u64, Option<[u8; SALT_BYTES]>), c_int> {
        let stored = self.real_size()?;
        if stored == 0 {
            return Ok((0, None));
        }
        let mut head = [0u8; HEADER];
        if stored < HEADER as u64 || !self.real_read(&mut head, 0)? {
            return Err(ffi::SQLITE_NOTADB);
        }
        if head[..8] != MAGIC || head[8 + SALT_BYTES..] != [0u8; HEADER - 8 - SALT_BYTES] {
            return Err(ffi::SQLITE_NOTADB);
        }
        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&head[8..8 + SALT_BYTES]);
        Ok((stored, Some(salt)))
    }

    fn sealing_key(&mut self, salt: &[u8; SALT_BYTES]) -> Key {
        match &self.sealing {
            Some((known, key)) if known == salt => key.clone(),
            _ => {
                let key = file_key(&self.master, salt);
                self.sealing = Some((*salt, key.clone()));
                key
            }
        }
    }

    /// Read and open the blocks `range` names that the file has, once; `None` when one fails to
    /// open.
    fn try_blocks(&mut self, range: Range) -> Result<Option<Blocks>, c_int> {
        let (stored, salt) = self.header()?;
        let Some(salt) = salt else {
            return Ok(Some(Blocks::default()));
        };
        let total = (stored - HEADER as u64) / PHYS_BLOCK as u64;
        let (first, end) = match range {
            Range::Span(first, count) => (first, first.saturating_add(count).min(total)),
            Range::Tail => (total.saturating_sub(1), total),
        };
        let mut opened = Vec::new();
        if first < end {
            let count = usize::try_from(end - first).map_err(|_| ffi::SQLITE_IOERR_READ)?;
            let mut stored_blocks = vec![0u8; count * PHYS_BLOCK];
            if !self.real_read(&mut stored_blocks, block_at(first))? {
                return Ok(None);
            }
            let key = self.sealing_key(&salt);
            for (index, stored_block) in (first..).zip(stored_blocks.as_chunks::<PHYS_BLOCK>().0) {
                let Some(block) = open_block(&key, &salt, index, stored_block) else {
                    return Ok(None);
                };
                if index + 1 < total && block.valid != LOGICAL_BLOCK {
                    return Ok(None);
                }
                opened.push(block);
            }
        }
        Ok(Some(Blocks {
            salt: Some(salt),
            total,
            first,
            opened,
        }))
    }

    fn blocks(&mut self, range: Range) -> Result<Blocks, c_int> {
        retry(|| self.try_blocks(range))
    }

    /// The length of the file SQLite sees.
    pub(super) fn size(&mut self) -> Result<u64, c_int> {
        Ok(self.blocks(Range::Tail)?.end())
    }

    /// Fill `buf` from `at` in the file SQLite sees, zero past its end.
    pub(super) fn read(&mut self, buf: &mut [u8], at: u64) -> c_int {
        buf.fill(0);
        if buf.is_empty() {
            return ffi::SQLITE_OK;
        }
        let end = at + buf.len() as u64;
        let first = at / LB;
        let last = (end - 1) / LB;
        let blocks = match self.blocks(Range::Span(first, last - first + 1)) {
            Ok(blocks) => blocks,
            Err(code) => return code,
        };
        for (index, block) in (first..).zip(&blocks.opened) {
            let start = index * LB;
            let (from, to) = (at.max(start), end.min(start + block.valid as u64));
            if from < to {
                buf[(from - at) as usize..(to - at) as usize]
                    .copy_from_slice(&block.data[(from - start) as usize..(to - start) as usize]);
            }
        }
        if blocks.end() < end {
            ffi::SQLITE_IOERR_SHORT_READ
        } else {
            ffi::SQLITE_OK
        }
    }

    /// Write `data` at `at` in the file SQLite sees: reseal every block it touches, and zeros in
    /// any gap past the end.
    pub(super) fn write(&mut self, data: &[u8], at: u64) -> Result<(), c_int> {
        if data.is_empty() {
            return Ok(());
        }
        let end = at + data.len() as u64;
        let mut tail = self.blocks(Range::Tail)?;
        let old_size = tail.end();
        let total = tail.total;
        let mut tail_block = tail.opened.pop();
        let (salt, fresh) = match tail.salt {
            Some(salt) => (salt, false),
            None => {
                let mut salt = [0u8; SALT_BYTES];
                getrandom::fill(&mut salt).map_err(|_| ffi::SQLITE_IOERR_WRITE)?;
                (salt, true)
            }
        };
        let key = self.sealing_key(&salt);
        let new_size = old_size.max(end);
        let first = at.min(old_size) / LB;
        let last = (end - 1) / LB;
        let mut out = Vec::with_capacity(HEADER + (last - first + 1) as usize * PHYS_BLOCK);
        if fresh {
            out.extend_from_slice(&MAGIC);
            out.extend_from_slice(&salt);
            out.extend_from_slice(&[0u8; HEADER - 8 - SALT_BYTES]);
        }
        for index in first..=last {
            let start = index * LB;
            let covered = at <= start && start + LB <= end;
            let mut block = if covered || start >= old_size {
                Zeroizing::new([0u8; LOGICAL_BLOCK])
            } else if index + 1 == total
                && let Some(block) = tail_block.take()
            {
                block.data
            } else {
                retry(|| self.try_blocks(Range::Span(index, 1)))?
                    .opened
                    .pop()
                    .map_or_else(|| Zeroizing::new([0u8; LOGICAL_BLOCK]), |block| block.data)
            };
            // A block of the gap before `at` takes none of `data`, only its new valid length.
            let (from, to) = (at.max(start), end.min(start + LB));
            if from < to {
                block[(from - start) as usize..(to - start) as usize]
                    .copy_from_slice(&data[(from - at) as usize..(to - at) as usize]);
            }
            let valid = (new_size - start).min(LB) as usize;
            seal_block(&key, &salt, index, valid, &block, &mut out)?;
        }
        self.real_write(&out, if fresh { 0 } else { block_at(first) })
    }

    /// Cut or grow the file SQLite sees to `size`. Cut to nothing, the stored file empties, and
    /// its next write starts a new header with a new salt.
    pub(super) fn truncate(&mut self, size: u64) -> Result<(), c_int> {
        if size == 0 {
            return self.real_truncate(0);
        }
        let tail = self.blocks(Range::Tail)?;
        let old_size = tail.end();
        if size > old_size {
            return self.write(&[0], size - 1);
        }
        let Some(salt) = tail.salt.filter(|_| size < old_size) else {
            return Ok(());
        };
        let count = size.div_ceil(LB);
        let last = count - 1;
        let valid = (size - last * LB) as usize;
        let kept = self.blocks(Range::Span(last, 1))?.opened.pop();
        self.real_truncate(block_at(count))?;
        if let Some(block) = kept.filter(|block| block.valid != valid) {
            let key = self.sealing_key(&salt);
            let mut out = Vec::with_capacity(PHYS_BLOCK);
            seal_block(&key, &salt, last, valid, &block.data, &mut out)?;
            self.real_write(&out, block_at(last))?;
        }
        Ok(())
    }
}
