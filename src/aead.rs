//! Minimal XChaCha20-Poly1305 AEAD helpers matching the `TSVFS001` on-disk block format.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

/// A data key's length in bytes.
pub(crate) const KEY_BYTES: usize = 32;

/// An XChaCha20-Poly1305 nonce's length in bytes.
pub(crate) const NONCE_BYTES: usize = 24;

/// A plain 32-byte key, zeroed when dropped.
pub type Key = Zeroizing<[u8; KEY_BYTES]>;

/// Failure to generate randomness or encrypt plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// OS randomness failed.
    Random,
    /// AEAD encryption failed.
    Seal,
}

/// Generate a fresh random 32-byte key.
pub(crate) fn generate_key() -> Result<Key, Error> {
    let mut key: Key = Zeroizing::new([0u8; KEY_BYTES]);
    getrandom::fill(key.as_mut_slice()).map_err(|_| Error::Random)?;
    Ok(key)
}

/// Build length-prefixed associated data from `parts` (`u32::to_be_bytes(part.len()) || part`
/// for each part).
pub(crate) fn length_prefixed_aad(parts: &[&[u8]]) -> Vec<u8> {
    let capacity = parts.iter().map(|p| 4 + p.len()).sum();
    let mut aad = Vec::with_capacity(capacity);
    for part in parts {
        aad.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// Seal `plain` under `key` with `aad`, returning `(nonce, ciphertext_and_tag)`.
pub(crate) fn seal_detached(
    key: &Key,
    aad: &[u8],
    plain: &[u8],
) -> Result<([u8; NONCE_BYTES], Vec<u8>), Error> {
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let cipher = XChaCha20Poly1305::new((&**key).into());
    let ciphertext = cipher
        .encrypt((&nonce).into(), Payload { msg: plain, aad })
        .map_err(|_| Error::Seal)?;
    Ok((nonce, ciphertext))
}

/// Open `ciphertext` with detached `nonce` under `key` and `aad`.
pub(crate) fn open_detached(
    key: &Key,
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let nonce: &[u8; NONCE_BYTES] = nonce.try_into().ok()?;
    let cipher = XChaCha20Poly1305::new((&**key).into());
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}
