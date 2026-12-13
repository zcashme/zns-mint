use zcash_protocol::consensus::NetworkType;

use crate::attestation::REPORT_DATA_LEN;
use crate::custody::Manifest;

pub const GENESIS_DOMAIN: &[u8] = b"ZNS_GENESIS_V1";

pub const GENESIS_ENCODING_LEN: usize = 4 + 1 + 32 + 32 + 32 + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetworkId {
    Mainnet = 1,
    Testnet = 2,
}

impl From<NetworkId> for NetworkType {
    fn from(id: NetworkId) -> Self {
        match id {
            NetworkId::Mainnet => Self::Main,
            NetworkId::Testnet => Self::Test,
        }
    }
}

impl TryFrom<NetworkType> for NetworkId {
    type Error = NetworkType;

    fn try_from(network: NetworkType) -> Result<Self, Self::Error> {
        match network {
            NetworkType::Main => Ok(Self::Mainnet),
            NetworkType::Test => Ok(Self::Testnet),
            NetworkType::Regtest => Err(network),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisRecord {
    pub version: u32,
    pub network: NetworkId,
    pub seed_fingerprint: [u8; 32],
    pub capsule_hash: [u8; 32],
    pub anchor_txid: [u8; 32],
    pub birthday: u32,
}

impl GenesisRecord {
    pub fn new(network: NetworkId, manifest: &Manifest, capsule_hash: [u8; 32]) -> Self {
        let mut anchor_txid = *manifest.anchor_txid.as_ref();
        anchor_txid.reverse();
        Self {
            version: 1,
            network,
            seed_fingerprint: manifest.seed_fingerprint.to_bytes(),
            capsule_hash,
            anchor_txid,
            birthday: u32::from(manifest.birthday),
        }
    }
}

pub fn canonical_encoding(record: &GenesisRecord) -> [u8; GENESIS_ENCODING_LEN] {
    let mut out = [0u8; GENESIS_ENCODING_LEN];
    let mut offset = 0;
    write_bytes(&mut out, &mut offset, &record.version.to_le_bytes());
    write_bytes(&mut out, &mut offset, &[record.network as u8]);
    write_bytes(&mut out, &mut offset, &record.seed_fingerprint);
    write_bytes(&mut out, &mut offset, &record.capsule_hash);
    write_bytes(&mut out, &mut offset, &record.anchor_txid);
    write_bytes(&mut out, &mut offset, &record.birthday.to_le_bytes());
    debug_assert_eq!(offset, GENESIS_ENCODING_LEN);
    out
}

pub fn genesis_report_data(record: &GenesisRecord) -> [u8; REPORT_DATA_LEN] {
    let encoding = canonical_encoding(record);
    let mut input = Vec::with_capacity(GENESIS_DOMAIN.len() + encoding.len());
    input.extend_from_slice(GENESIS_DOMAIN);
    input.extend_from_slice(&encoding);
    crate::blake2b::<REPORT_DATA_LEN>(&input)
}

pub fn document(record: &GenesisRecord, report: &[u8]) -> Vec<u8> {
    let network = crate::network_label(record.network.into());
    serde_json::to_vec_pretty(&serde_json::json!({
        "version": record.version,
        "network": network,
        "seed_fingerprint": hex::encode(record.seed_fingerprint),
        "capsule_hash": hex::encode(record.capsule_hash),
        "anchor_txid": hex::encode(record.anchor_txid),
        "birthday": record.birthday,
        "report": hex::encode(report),
    }))
    .expect("a JSON object of strings and numbers serializes")
}

fn write_bytes(out: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = *offset + bytes.len();
    out[*offset..end].copy_from_slice(bytes);
    *offset = end;
}
