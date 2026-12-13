#[cfg(all(feature = "non-tee", not(debug_assertions)))]
compile_error!(
    "the non-tee feature is a development escape hatch (public sealing keys, no attestation) and must not be enabled in release/production builds"
);

pub mod access_code;
pub mod attestation;
pub mod capsule;
pub mod custody;
pub mod genesis;
pub mod id_key;
pub mod identity;
pub mod migration;
#[cfg(feature = "non-tee")]
pub mod regtest;
pub mod sealing;
pub mod upgrade;

use blake2b_simd::Params as Blake2bParams;
use zcash_protocol::consensus::NetworkType;

pub const fn network_label(network: NetworkType) -> &'static str {
    match network {
        NetworkType::Main => "mainnet",
        NetworkType::Test => "testnet",
        NetworkType::Regtest => "regtest",
    }
}

pub(crate) fn blake2b<const N: usize>(input: &[u8]) -> [u8; N] {
    let digest = Blake2bParams::new().hash_length(N).hash(input);
    let mut out = [0u8; N];
    out.copy_from_slice(digest.as_bytes());
    out
}
