//! Channel encoding and the reports that bind a migration attempt.
//!
//! The X25519 seed wrap lives in `zns-canon`: `generate_ephemeral_keypair`,
//! `encrypt_seed`, and `decrypt_seed`. This module checks the receipt and
//! builds the source, transfer, and receipt reports.

use blake2b_simd::Params as Blake2bParams;
use secrecy::{ExposeSecret, Secret};
use thiserror::Error;
use zns_canon::attestation::REPORT_DATA_LEN;
use zns_canon::capsule::{CIPHERTEXT_LEN, NONCE_LEN, SEED_LEN};
use zns_canon::migration::{EncryptedSeedTransfer, MigrationOffer};
use zns_canon::upgrade::{self, UpgradeManifest};

pub use zns_canon::migration::TRANSFER_LEN;

/// Domain separation for [`source_report_data`].
///
/// Distinct from the offer, transfer, and receipt domains. The source
/// requests this report before unsealing and does not publish it.
pub const SOURCE_REPORT_DOMAIN: &[u8] = b"ZNS_MIGRATION_SOURCE_V1";

/// Domain separation for [`transfer_report_data`].
///
/// Distinct from `ZNS_MIGRATION_V1`, which binds only the target's offer.
pub const TRANSFER_REPORT_DOMAIN: &[u8] = b"ZNS_MIGRATION_TRANSFER_V1";

/// Domain separation for [`receipt_report_data`].
///
/// Distinct from the offer and transfer domains, so those reports cannot
/// be presented as a receipt.
pub const RECEIPT_REPORT_DOMAIN: &[u8] = b"ZNS_MIGRATION_RECEIPT_V1";

/// `ephemeral_pubkey || nonce || manifest_hash`.
pub const OFFER_LEN: usize = 32 + 32 + 32;

/// `manifest_hash || new_capsule_hash || seed_fingerprint`.
pub const RECEIPT_LEN: usize = 32 + 32 + 32;

/// What M2 sends after it has resealed the seed and reopened that capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationReceipt {
    pub manifest_hash: [u8; 32],
    pub new_capsule_hash: [u8; 32],
    pub seed_fingerprint: [u8; 32],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HandoffError {
    #[error("migration offer is {actual} bytes, expected {expected}")]
    BadOffer { actual: usize, expected: usize },

    #[error("encrypted seed is {actual} bytes, expected {expected}")]
    BadTransfer { actual: usize, expected: usize },

    #[error("migration receipt is {actual} bytes, expected {expected}")]
    BadReceipt { actual: usize, expected: usize },

    #[error("reopened capsule does not hold the migrated seed")]
    SeedMismatch,

    #[error("migration receipt manifest hash does not match")]
    ReceiptManifest,

    #[error("migration receipt seed fingerprint does not match the source capsule")]
    ReceiptFingerprint,

    #[error("migration receipt names the source capsule, not a resealed capsule")]
    ReceiptUnchanged,

    #[error("migration receipt capsule hash is empty")]
    ReceiptEmpty,
}

/// `BLAKE2b-512(b"ZNS_MIGRATION_SOURCE_V1" || offer)`.
///
/// The source passes this to `get_attestation` before unsealing; it is
/// never written to the channel. The published source attestation is
/// [`transfer_report_data`].
pub fn source_report_data(offer: &MigrationOffer) -> [u8; REPORT_DATA_LEN] {
    let offer_bytes = encode_offer(offer);
    let mut input = Vec::with_capacity(SOURCE_REPORT_DOMAIN.len() + offer_bytes.len());
    input.extend_from_slice(SOURCE_REPORT_DOMAIN);
    input.extend_from_slice(&offer_bytes);
    blake2b_512(&input)
}

/// `BLAKE2b-512(b"ZNS_MIGRATION_TRANSFER_V1" || offer || transfer || BLAKE2b-256(custody_manifest))`.
///
/// The target decrypts only when the source report matches these bytes, so
/// swapped seed or manifest in the channel fails the check.
pub fn transfer_report_data(
    offer: &MigrationOffer,
    transfer: &EncryptedSeedTransfer,
    custody_manifest: &[u8],
) -> [u8; REPORT_DATA_LEN] {
    let offer_bytes = encode_offer(offer);
    let transfer_bytes = encode_transfer(transfer);
    let mut input = Vec::with_capacity(
        TRANSFER_REPORT_DOMAIN.len() + offer_bytes.len() + transfer_bytes.len() + 32,
    );
    input.extend_from_slice(TRANSFER_REPORT_DOMAIN);
    input.extend_from_slice(&offer_bytes);
    input.extend_from_slice(&transfer_bytes);
    input.extend_from_slice(&blake2b_256(custody_manifest));
    blake2b_512(&input)
}

/// `BLAKE2b-512(b"ZNS_MIGRATION_RECEIPT_V1" || offer || receipt)`.
///
/// The target passes this to `get_attestation` after the resealed
/// capsule is on disk. The source accepts a receipt only when its report
/// matches these exact bytes, so a writer who knows the seed fingerprint
/// cannot finish the attempt with a receipt the target did not produce.
pub fn receipt_report_data(
    offer: &MigrationOffer,
    receipt: &MigrationReceipt,
) -> [u8; REPORT_DATA_LEN] {
    let offer_bytes = encode_offer(offer);
    let receipt_bytes = encode_receipt(receipt);
    let mut input =
        Vec::with_capacity(RECEIPT_REPORT_DOMAIN.len() + offer_bytes.len() + receipt_bytes.len());
    input.extend_from_slice(RECEIPT_REPORT_DOMAIN);
    input.extend_from_slice(&offer_bytes);
    input.extend_from_slice(&receipt_bytes);
    blake2b_512(&input)
}

pub fn ensure_same_seed(
    left: &Secret<[u8; SEED_LEN]>,
    right: &Secret<[u8; SEED_LEN]>,
) -> Result<(), HandoffError> {
    if ct_eq(left.expose_secret(), right.expose_secret()) {
        Ok(())
    } else {
        Err(HandoffError::SeedMismatch)
    }
}

/// BLAKE2b-256 of the on-disk capsule bytes.
///
/// Same construction as `zns-keygen`'s `capsule_hash_blake2b256`: the raw
/// capsule, with no extra domain string.
pub fn hash_capsule(bytes: &[u8]) -> [u8; 32] {
    blake2b_256(bytes)
}

pub fn verify_receipt(
    receipt: &MigrationReceipt,
    manifest: &UpgradeManifest,
    source_capsule_bytes: &[u8],
    source_fingerprint: &[u8; 32],
) -> Result<(), HandoffError> {
    if receipt.manifest_hash != upgrade::manifest_hash(manifest) {
        return Err(HandoffError::ReceiptManifest);
    }
    if !ct_eq(&receipt.seed_fingerprint, source_fingerprint) {
        return Err(HandoffError::ReceiptFingerprint);
    }
    if receipt.new_capsule_hash == [0u8; 32] {
        return Err(HandoffError::ReceiptEmpty);
    }
    if ct_eq(
        &receipt.new_capsule_hash,
        &hash_capsule(source_capsule_bytes),
    ) {
        return Err(HandoffError::ReceiptUnchanged);
    }
    Ok(())
}

pub fn encode_offer(offer: &MigrationOffer) -> [u8; OFFER_LEN] {
    let mut out = [0u8; OFFER_LEN];
    out[..32].copy_from_slice(&offer.ephemeral_pubkey);
    out[32..64].copy_from_slice(&offer.nonce);
    out[64..].copy_from_slice(&offer.manifest_hash);
    out
}

pub fn decode_offer(bytes: &[u8]) -> Result<MigrationOffer, HandoffError> {
    if bytes.len() != OFFER_LEN {
        return Err(HandoffError::BadOffer {
            actual: bytes.len(),
            expected: OFFER_LEN,
        });
    }
    let mut offer = MigrationOffer {
        ephemeral_pubkey: [0u8; 32],
        nonce: [0u8; 32],
        manifest_hash: [0u8; 32],
    };
    offer.ephemeral_pubkey.copy_from_slice(&bytes[..32]);
    offer.nonce.copy_from_slice(&bytes[32..64]);
    offer.manifest_hash.copy_from_slice(&bytes[64..]);
    Ok(offer)
}

pub fn encode_transfer(transfer: &EncryptedSeedTransfer) -> [u8; TRANSFER_LEN] {
    let mut out = [0u8; TRANSFER_LEN];
    out[..32].copy_from_slice(&transfer.sender_ephemeral_pubkey);
    out[32..32 + NONCE_LEN].copy_from_slice(&transfer.nonce);
    out[32 + NONCE_LEN..].copy_from_slice(&transfer.ciphertext);
    out
}

pub fn decode_transfer(bytes: &[u8]) -> Result<EncryptedSeedTransfer, HandoffError> {
    if bytes.len() != TRANSFER_LEN {
        return Err(HandoffError::BadTransfer {
            actual: bytes.len(),
            expected: TRANSFER_LEN,
        });
    }
    let mut transfer = EncryptedSeedTransfer {
        sender_ephemeral_pubkey: [0u8; 32],
        nonce: [0u8; NONCE_LEN],
        ciphertext: [0u8; CIPHERTEXT_LEN],
    };
    transfer
        .sender_ephemeral_pubkey
        .copy_from_slice(&bytes[..32]);
    transfer.nonce.copy_from_slice(&bytes[32..32 + NONCE_LEN]);
    transfer
        .ciphertext
        .copy_from_slice(&bytes[32 + NONCE_LEN..]);
    Ok(transfer)
}

pub fn encode_receipt(receipt: &MigrationReceipt) -> [u8; RECEIPT_LEN] {
    let mut out = [0u8; RECEIPT_LEN];
    out[..32].copy_from_slice(&receipt.manifest_hash);
    out[32..64].copy_from_slice(&receipt.new_capsule_hash);
    out[64..].copy_from_slice(&receipt.seed_fingerprint);
    out
}

pub fn decode_receipt(bytes: &[u8]) -> Result<MigrationReceipt, HandoffError> {
    if bytes.len() != RECEIPT_LEN {
        return Err(HandoffError::BadReceipt {
            actual: bytes.len(),
            expected: RECEIPT_LEN,
        });
    }
    let mut receipt = MigrationReceipt {
        manifest_hash: [0u8; 32],
        new_capsule_hash: [0u8; 32],
        seed_fingerprint: [0u8; 32],
    };
    receipt.manifest_hash.copy_from_slice(&bytes[..32]);
    receipt.new_capsule_hash.copy_from_slice(&bytes[32..64]);
    receipt.seed_fingerprint.copy_from_slice(&bytes[64..]);
    Ok(receipt)
}

fn blake2b_512(input: &[u8]) -> [u8; REPORT_DATA_LEN] {
    let digest = Blake2bParams::new()
        .hash_length(REPORT_DATA_LEN)
        .to_state()
        .update(input)
        .finalize();
    let mut out = [0u8; REPORT_DATA_LEN];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn blake2b_256(input: &[u8]) -> [u8; 32] {
    let digest = Blake2bParams::new()
        .hash_length(32)
        .to_state()
        .update(input)
        .finalize();
    digest.as_bytes()[..32]
        .try_into()
        .expect("BLAKE2b-256 length")
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
