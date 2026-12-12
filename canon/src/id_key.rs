//! The seed's ID key, and the SEV-SNP ID block it signs.
//!
//! A guest launched with an ID block signed by this key has the key mixed into
//! every key it derives. AMD 56860 rev. 1.58, section 7.2, Table 18: "If an
//! author key was not provided, then the firmware uses the ID key instead."
//! The measurement is optional there, so every release whose ID block this
//! key signs can derive the same sealing key on one chip.
//!
//! The layouts are the specification's: the ID block is Table 73, the ID
//! authentication structure Table 74, the signature Table 141 and the public
//! key Table 142. No author key is used.

use hkdf::Hkdf;
use p384::ecdsa::signature::Signer;
use p384::ecdsa::{Signature, SigningKey};
use p384::elliptic_curve::bigint::{NonZero, U448};
use secrecy::{ExposeSecret, Secret};
use sha2::{Digest, Sha384};
use zeroize::Zeroize;

use crate::capsule::SEED_LEN;

/// HKDF-SHA-384 info that turns the seed into the ID key. Changing it changes
/// the sealing key of every guest launched under the ID key.
pub const ID_KEY_INFO: &[u8] = b"ZNS_ID_KEY_V1";

/// Table 73.
pub const ID_BLOCK_LEN: usize = 0x60;
/// Table 142.
pub const PUBLIC_KEY_LEN: usize = 0x404;
/// Table 74.
pub const ID_AUTH_LEN: usize = 0x1000;

const SIGNATURE_LEN: usize = 0x200;
const COMPONENT_LEN: usize = 72;
const ECDSA_P384_SHA384: u32 = 1;
const CURVE_P384: u32 = 2;
const ID_BLOCK_VERSION: u32 = 1;

/// The order of P-384, minus one, padded to 448 bits.
const ORDER_MINUS_ONE: U448 = U448::from_be_hex(concat!(
    "0000000000000000",
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf",
    "581a0db248b0a77aecec196accc52972",
));

/// The seed's ID key: an ECDSA P-384 key derived from the seed.
pub struct IdKey(SigningKey);

impl IdKey {
    /// HKDF-SHA-384 of the seed with [`ID_KEY_INFO`] gives 56 bytes `c`. The
    /// private key is `(c mod (n - 1)) + 1`: FIPS 186-5, appendix A.2.1, key
    /// pair generation using extra random bits.
    pub fn from_seed(seed: &Secret<[u8; SEED_LEN]>) -> Self {
        let mut c = [0u8; 56];
        Hkdf::<Sha384>::new(None, seed.expose_secret())
            .expand(ID_KEY_INFO, &mut c)
            .expect("56 bytes is a valid HKDF-SHA-384 output length");
        let modulus = NonZero::new(ORDER_MINUS_ONE).expect("n - 1 is not zero");
        let mut d = U448::from_be_slice(&c)
            .rem(&modulus)
            .wrapping_add(&U448::ONE)
            .to_be_bytes();
        c.zeroize();
        let key = SigningKey::from_slice(&d[8..]).expect("1 <= d < n is a valid P-384 private key");
        d.zeroize();
        Self(key)
    }

    /// The public key, in the layout of Table 142.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let point = self.0.verifying_key().to_sec1_point(false);
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[..4].copy_from_slice(&CURVE_P384.to_le_bytes());
        out[0x04..0x4C].copy_from_slice(&component(point.x().expect("uncompressed point")));
        out[0x4C..0x94].copy_from_slice(&component(point.y().expect("uncompressed point")));
        out
    }

    /// SHA-384 of [`Self::public_key`]: the `ID_KEY_DIGEST` of an attestation
    /// report from a guest launched under this key.
    pub fn digest(&self) -> [u8; 48] {
        Sha384::digest(self.public_key()).into()
    }

    /// The ID authentication structure of Table 74 for `id_block`: the block's
    /// signature and this key, with no author key. ECDSA P-384 with SHA-384,
    /// deterministic (RFC 6979), so the same inputs give the same bytes.
    pub fn sign(&self, id_block: &[u8; ID_BLOCK_LEN]) -> [u8; ID_AUTH_LEN] {
        let signature: Signature = self.0.sign(id_block);
        let (r, s) = signature.split_bytes();
        let mut sig = [0u8; SIGNATURE_LEN];
        sig[..0x48].copy_from_slice(&component(&r));
        sig[0x48..0x90].copy_from_slice(&component(&s));
        let mut out = [0u8; ID_AUTH_LEN];
        out[..4].copy_from_slice(&ECDSA_P384_SHA384.to_le_bytes());
        out[0x40..0x240].copy_from_slice(&sig);
        out[0x240..0x644].copy_from_slice(&self.public_key());
        out
    }
}

/// The ID block of Table 73 for a guest with this launch `measurement` and
/// `policy`. Family ID, image ID and guest SVN are zero.
pub fn id_block(measurement: &[u8; 48], policy: u64) -> [u8; ID_BLOCK_LEN] {
    let mut out = [0u8; ID_BLOCK_LEN];
    out[..0x30].copy_from_slice(measurement);
    out[0x50..0x54].copy_from_slice(&ID_BLOCK_VERSION.to_le_bytes());
    out[0x58..0x60].copy_from_slice(&policy.to_le_bytes());
    out
}

/// A big-endian 48-byte value as a zero-extended little-endian 72-byte one.
fn component(big_endian: &[u8]) -> [u8; COMPONENT_LEN] {
    let mut out = [0u8; COMPONENT_LEN];
    for (slot, byte) in out.iter_mut().zip(big_endian.iter().rev()) {
        *slot = *byte;
    }
    out
}
