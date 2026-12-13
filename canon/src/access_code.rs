use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const SCALAR_DOMAIN: &[u8] = b"ZNS/access-code/x25519/v1";

pub const ISSUER_PUBLIC_KEY: [u8; 32] = [
    0xfb, 0xd1, 0x2e, 0xed, 0x08, 0xb8, 0xc1, 0xe3, 0x43, 0xab, 0x4b, 0x98, 0x22, 0x82, 0x1d, 0x51,
    0x13, 0xb0, 0xe3, 0xa7, 0x11, 0x00, 0x1d, 0x81, 0xed, 0xb8, 0xd5, 0xcf, 0xa3, 0x4e, 0xab, 0x52,
];

pub const PURPOSE: &[u8] = b"zns-access-code-v1";

type HmacSha256 = Hmac<Sha256>;

pub fn seed_scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(seed).expect("HMAC-SHA256 accepts any key length");
    mac.update(SCALAR_DOMAIN);
    let mut out = mac.finalize().into_bytes();
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&out);
    out.zeroize();
    scalar
}

pub fn purpose(shared: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(shared).expect("HMAC-SHA256 accepts any key length");
    mac.update(PURPOSE);
    let mut out = mac.finalize().into_bytes();
    let mut digest = Zeroizing::new([0u8; 32]);
    digest.copy_from_slice(&out);
    out.zeroize();
    digest
}

pub fn purpose_key(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let scalar = seed_scalar(seed);
    let shared = StaticSecret::from(*scalar).diffie_hellman(&PublicKey::from(ISSUER_PUBLIC_KEY));
    assert!(
        shared.was_contributory(),
        "the issuer public key is not a contributory X25519 point"
    );
    purpose(shared.as_bytes())
}

pub fn code(purpose_key: &[u8; 32], name: &str) -> u32 {
    let mut mac =
        HmacSha256::new_from_slice(purpose_key).expect("HMAC-SHA256 accepts any key length");
    mac.update(name.as_bytes());
    let mut digest = mac.finalize().into_bytes();
    let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    digest.zeroize();
    n % 1_000_000
}
