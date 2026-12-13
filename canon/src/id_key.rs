use hkdf::Hkdf;
use p384::ecdsa::signature::Signer;
use p384::ecdsa::{Signature, SigningKey};
use p384::elliptic_curve::bigint::{NonZero, U448};
use secrecy::{ExposeSecret, Secret};
use sha2::{Digest, Sha384};
use zeroize::Zeroize;

use crate::capsule::SEED_LEN;

pub const ID_KEY_INFO: &[u8] = b"ZNS_ID_KEY_V1";

pub const ID_BLOCK_LEN: usize = 0x60;
pub const PUBLIC_KEY_LEN: usize = 0x404;
pub const ID_AUTH_LEN: usize = 0x1000;

const SIGNATURE_LEN: usize = 0x200;
const COMPONENT_LEN: usize = 72;
const ECDSA_P384_SHA384: u32 = 1;
const CURVE_P384: u32 = 2;
const ID_BLOCK_VERSION: u32 = 1;

const ORDER_MINUS_ONE: U448 = U448::from_be_hex(concat!(
    "0000000000000000",
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf",
    "581a0db248b0a77aecec196accc52972",
));

pub struct IdKey(SigningKey);

impl IdKey {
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

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let point = self.0.verifying_key().to_sec1_point(false);
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[..4].copy_from_slice(&CURVE_P384.to_le_bytes());
        out[0x04..0x4C].copy_from_slice(&component(point.x().expect("uncompressed point")));
        out[0x4C..0x94].copy_from_slice(&component(point.y().expect("uncompressed point")));
        out
    }

    pub fn digest(&self) -> [u8; 48] {
        Sha384::digest(self.public_key()).into()
    }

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

pub fn id_block(measurement: &[u8; 48], policy: u64) -> [u8; ID_BLOCK_LEN] {
    let mut out = [0u8; ID_BLOCK_LEN];
    out[..0x30].copy_from_slice(measurement);
    out[0x50..0x54].copy_from_slice(&ID_BLOCK_VERSION.to_le_bytes());
    out[0x58..0x60].copy_from_slice(&policy.to_le_bytes());
    out
}

fn component(big_endian: &[u8]) -> [u8; COMPONENT_LEN] {
    let mut out = [0u8; COMPONENT_LEN];
    for (slot, byte) in out.iter_mut().zip(big_endian.iter().rev()) {
        *slot = *byte;
    }
    out
}
