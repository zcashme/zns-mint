use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zcash_protocol::consensus::{BlockHeight, NetworkType};
use zcash_protocol::TxId;
use zip32::fingerprint::SeedFingerprint;

use crate::network_label;

pub const FILE: &str = "zns_custody_manifest.toml";

pub const PATH: &str = "keys/zns_custody_manifest.toml";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Raw")]
pub struct Manifest {
    pub network: NetworkType,
    pub seed_fingerprint: SeedFingerprint,
    pub anchor_txid: TxId,
    pub birthday: BlockHeight,
}

#[derive(Deserialize)]
struct Raw {
    network: String,
    seed_fingerprint: String,
    anchor_txid: String,
    birthday: u32,
}

impl TryFrom<Raw> for Manifest {
    type Error = String;

    fn try_from(raw: Raw) -> Result<Self, Self::Error> {
        let network = [NetworkType::Main, NetworkType::Test, NetworkType::Regtest]
            .into_iter()
            .find(|network| network_label(*network) == raw.network)
            .ok_or_else(|| format!("no known network {:?}", raw.network))?;
        Ok(Self {
            network,
            seed_fingerprint: SeedFingerprint::from_str(raw.seed_fingerprint.trim())
                .map_err(|_| "invalid seed fingerprint")?,
            anchor_txid: TxId::from_hex(raw.anchor_txid.trim())
                .map_err(|_| "anchor txid is not 64 hex digits")?,
            birthday: BlockHeight::from_u32(raw.birthday),
        })
    }
}

impl FromStr for Manifest {
    type Err = toml::de::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        toml::from_str(text)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Record {
    pub manifest_version: u32,
    pub network: String,
    pub seed_fingerprint: String,
    pub capsule_file: String,
    pub capsule_hash_blake2b256: String,
    pub capsule_format: String,
    pub seed_length: usize,
    pub treasury_account: u32,
    pub registry_account: u32,
    pub treasury_address: String,
    pub anchor_txid: String,
    pub birthday: u32,
    pub sealing: String,
    pub sealing_root_key: String,
    pub sealing_guest_fields: String,
    pub guest_policy: String,
    pub tcb_version: String,
    pub rng: String,
    pub attestation_file: String,
    pub attestation_hash_blake2b256: String,
    pub report_data_hash_blake2b256: String,
    pub measurement: String,
    pub attestation_sig_algo: String,
    pub migration: String,
    pub signer_socket: String,
}

impl Record {
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("a flat record serializes")
    }
}
