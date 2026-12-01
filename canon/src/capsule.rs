//! Sealed seed capsule: the seed's on-disk form.
//!
//! Format is unchanged from the pre-refactor inlined codec: postcard-serialised
//! `{ magic, fingerprint, nonce, ciphertext }`, magic = `b"ZNS_SEED"`, 24-byte
//! `XChaCha20Poly1305` nonce, AAD = `magic || fingerprint`, plaintext = the
//! 32-byte ZIP-32 seed. The sealing key is passed in by the caller —
//! derive it with [`crate::sealing::derive_sealing_key`] (production:
//! SNP hardware; `non-tee` builds: [`crate::sealing::dev_sealing_key`]) —
//! so this module is TEE-agnostic and the crypto is testable off-hardware.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::TryCryptoRng;
use secrecy::{ExposeSecret, Secret};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;
use zip32::fingerprint::SeedFingerprint;

use crate::sealing::SealingKey;

/// The capsule magic; the first 8 bytes of every ZNS seed capsule.
pub const MAGIC: [u8; 8] = *b"ZNS_SEED";

/// The `XChaCha20Poly1305` nonce length.
pub const NONCE_LEN: usize = 24;

/// The ZIP-32 seed length in bytes.
pub const SEED_LEN: usize = 32;

/// Poly1305 tag appended to the seed.
const TAG_LEN: usize = 16;

/// Ciphertext is the seed plus its tag.
pub const CIPHERTEXT_LEN: usize = SEED_LEN + TAG_LEN;

/// On-disk size: magic, fingerprint, nonce, ciphertext, and the two
/// postcard length bytes. A longer file is not a capsule.
pub const CAPSULE_LEN: usize = MAGIC.len() + 32 + 1 + NONCE_LEN + 1 + CIPHERTEXT_LEN;

/// Errors from capsule sealing, parsing, and unsealing.
#[derive(Debug, Error)]
pub enum CapsuleError {
    #[error("randomness source failed")]
    Rng,

    #[error("capsule magic mismatch (not a ZNS seed capsule)")]
    BadMagic,

    #[error("capsule nonce length {actual} != expected {expected}")]
    BadNonce { actual: usize, expected: usize },

    #[error("capsule length {actual} != expected {expected}")]
    BadLength { actual: usize, expected: usize },

    #[error("capsule ciphertext length {actual} != expected {expected}")]
    BadCiphertext { actual: usize, expected: usize },

    #[error("capsule file unreadable: {0}")]
    Read(#[from] std::io::Error),

    #[error("capsule parse failed: {0}")]
    Parse(String),

    #[error("capsule decryption failed (tampered ciphertext, wrong TEE, or wrong AAD)")]
    Decrypt,

    #[error("capsule sealing failed")]
    Seal,

    #[error("decrypted seed is not exactly {SEED_LEN} bytes")]
    BadSeedSize,

    #[error("capsule fingerprint does not match the seed it holds")]
    FingerprintMismatch,
}

/// The on-disk sealed seed envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capsule {
    pub magic: [u8; 8],
    pub fingerprint: [u8; 32],
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Reads at most one byte past [`CAPSULE_LEN`]. A different length is
/// refused before the bytes are parsed.
pub fn read_capsule_file(path: impl AsRef<Path>) -> Result<Vec<u8>, CapsuleError> {
    let file = File::open(path)?;
    let mut limited = file.take((CAPSULE_LEN + 1) as u64);
    let mut buf = Vec::with_capacity(CAPSULE_LEN + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() != CAPSULE_LEN {
        return Err(CapsuleError::BadLength {
            actual: buf.len(),
            expected: CAPSULE_LEN,
        });
    }
    Ok(buf)
}

/// Deserialises a capsule from its on-disk bytes (postcard).
/// The blob and both variable fields must be the fixed lengths.
pub fn parse_capsule(blob: &[u8]) -> Result<Capsule, CapsuleError> {
    if blob.len() != CAPSULE_LEN {
        return Err(CapsuleError::BadLength {
            actual: blob.len(),
            expected: CAPSULE_LEN,
        });
    }
    let capsule: Capsule =
        postcard::from_bytes(blob).map_err(|e| CapsuleError::Parse(e.to_string()))?;
    fixed_fields(&capsule)?;
    Ok(capsule)
}

/// Nonce and ciphertext are fixed sizes. Checked before decryption.
fn fixed_fields(capsule: &Capsule) -> Result<(), CapsuleError> {
    if capsule.nonce.len() != NONCE_LEN {
        return Err(CapsuleError::BadNonce {
            actual: capsule.nonce.len(),
            expected: NONCE_LEN,
        });
    }
    if capsule.ciphertext.len() != CIPHERTEXT_LEN {
        return Err(CapsuleError::BadCiphertext {
            actual: capsule.ciphertext.len(),
            expected: CIPHERTEXT_LEN,
        });
    }
    Ok(())
}

/// Serialises a capsule to its on-disk bytes (postcard).
pub fn serialize_capsule(capsule: &Capsule) -> Result<Vec<u8>, CapsuleError> {
    postcard::to_allocvec(capsule).map_err(|e| CapsuleError::Parse(e.to_string()))
}

/// Seals a 32-byte seed into a capsule under `sealing_key`.
///
/// The capsule's fingerprint field is computed from the seed itself (so
/// `unseal_seed` can re-derive and cross-check) and is bound into the AEAD
/// as additional authenticated data; any tampering with either fails
/// decryption.
pub fn seal_seed<R>(
    sealing_key: &SealingKey,
    seed: &Secret<[u8; SEED_LEN]>,
    rng: &mut R,
) -> Result<Capsule, CapsuleError>
where
    R: TryCryptoRng,
{
    let fingerprint = SeedFingerprint::from_seed(seed.expose_secret())
        .expect("ZIP-32 accepts 32-byte seeds")
        .to_bytes();

    let cipher =
        XChaCha20Poly1305::new_from_slice(sealing_key.expose()).expect("sealing key is 32 bytes");

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut nonce_bytes)
        .map_err(|_| CapsuleError::Rng)?;

    let mut aad = Vec::with_capacity(MAGIC.len() + fingerprint.len());
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&fingerprint);

    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: seed.expose_secret(),
                aad: &aad,
            },
        )
        .map_err(|_| CapsuleError::Seal);
    let ciphertext = ciphertext?;

    Ok(Capsule {
        magic: MAGIC,
        fingerprint,
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

/// Unseals a capsule under `sealing_key` (the same key `seal_seed` used).
///
/// Verifies (in order): the magic, the nonce and ciphertext lengths,
/// the AEAD tag with AAD = `magic || fingerprint`, the decrypted seed
/// length, and the fingerprint the seed derives to. The returned
/// [`Secret`] wipes on drop.
pub fn unseal_seed(
    sealing_key: &SealingKey,
    capsule: &Capsule,
) -> Result<Secret<[u8; SEED_LEN]>, CapsuleError> {
    if capsule.magic != MAGIC {
        return Err(CapsuleError::BadMagic);
    }
    fixed_fields(capsule)?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(sealing_key.expose()).expect("sealing key is 32 bytes");

    let mut aad = Vec::with_capacity(MAGIC.len() + capsule.fingerprint.len());
    aad.extend_from_slice(&capsule.magic);
    aad.extend_from_slice(&capsule.fingerprint);

    let plaintext = cipher.decrypt(
        &XNonce::try_from(capsule.nonce.as_slice()).expect("parse_capsule checks the nonce length"),
        Payload {
            msg: &capsule.ciphertext,
            aad: &aad,
        },
    );
    let mut plaintext = plaintext.map_err(|_| CapsuleError::Decrypt)?;

    if plaintext.len() != SEED_LEN {
        plaintext.zeroize();
        return Err(CapsuleError::BadSeedSize);
    }
    let mut seed_bytes = [0u8; SEED_LEN];
    seed_bytes.copy_from_slice(&plaintext);
    plaintext.zeroize();

    // Cross-check: the capsule's declared fingerprint must match what the
    // seed derives to. AEAD-with-AAD already forces this — tampering with
    // the fingerprint changes the AAD, so decrypt would have failed — but
    // an explicit check makes the invariant visible at the callsite.
    let actual = SeedFingerprint::from_seed(&seed_bytes)
        .expect("ZIP-32 accepts 32-byte seeds")
        .to_bytes();
    if actual != capsule.fingerprint {
        seed_bytes.zeroize();
        return Err(CapsuleError::FingerprintMismatch);
    }

    Ok(Secret::new(seed_bytes))
}

/// The capsule hash: BLAKE2b-256 of the capsule's on-disk bytes — the
/// `capsule_hash` in attestation layouts, the genesis record, and the
/// custody manifest.
pub fn hash(capsule_bytes: &[u8]) -> [u8; 32] {
    crate::blake2b(capsule_bytes)
}
