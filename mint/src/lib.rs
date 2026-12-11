// Development escape hatches must never reach a production artifact.
#[cfg(all(feature = "regtest", not(debug_assertions)))]
compile_error!(
    "regtest is a development-only feature and must not be enabled in release/production builds"
);
#[cfg(all(feature = "non-tee", not(debug_assertions)))]
compile_error!(
    "non-tee is a development escape hatch (public sealing keys, no attestation) and must not be enabled in release/production builds"
);
#[cfg(all(feature = "testnet", feature = "regtest"))]
compile_error!("testnet and regtest are mutually exclusive network features");

#[cfg(not(feature = "regtest"))]
#[cfg(not(feature = "testnet"))]
use zcash_protocol::consensus::{MainNetwork, MAIN_NETWORK};
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
use zcash_protocol::consensus::{TestNetwork, TEST_NETWORK};
#[cfg(feature = "regtest")]
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};
use zip32::AccountId;

/// The build-selected network type; exactly one per build.
#[cfg(not(feature = "regtest"))]
#[cfg(not(feature = "testnet"))]
pub type Network = MainNetwork;
/// The build-selected network type; exactly one per build.
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
pub type Network = TestNetwork;
/// The build-selected network type; exactly one per build.
#[cfg(feature = "regtest")]
pub type Network = LocalNetwork;

/// The one network value this build serves. Everything else that depends
/// on the network reads it from here.
#[cfg(not(feature = "regtest"))]
#[cfg(not(feature = "testnet"))]
pub const NETWORK: Network = MAIN_NETWORK;
/// The one network value this build serves. Everything else that depends
/// on the network reads it from here.
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
pub const NETWORK: Network = TEST_NETWORK;
/// The one network value this build serves. Everything else that depends
/// on the network reads it from here.
#[cfg(feature = "regtest")]
pub const NETWORK: Network = LocalNetwork {
    overwinter: Some(BlockHeight::from_u32(1)),
    sapling: Some(BlockHeight::from_u32(1)),
    blossom: Some(BlockHeight::from_u32(1)),
    heartwood: Some(BlockHeight::from_u32(1)),
    canopy: Some(BlockHeight::from_u32(1)),
    nu5: Some(BlockHeight::from_u32(1)),
    nu6: Some(BlockHeight::from_u32(1)),
    nu6_1: Some(BlockHeight::from_u32(4)),
    nu6_2: Some(BlockHeight::from_u32(4)),
    nu6_3: Some(BlockHeight::from_u32(4)),
    nu7: None,
};

/// The Treasury's ZIP-32 account: the user-facing payment lane.
pub const TREASURY_ACCOUNT: AccountId = AccountId::const_from_u32(0);
/// The Registry's ZIP-32 account: the sole Name Note signer.
pub const REGISTRY_ACCOUNT: AccountId = AccountId::const_from_u32(1);

pub mod boot;
pub use boot::{MintKeys, RegistryKeys, TreasuryKeys};
pub mod metrics;
pub mod mint;
pub mod note;
pub mod registry;
pub mod treasury;
pub mod wallet;
pub mod zcash;
