//! Authenticated statement of the finished genesis ceremony.
//!
//! The capsule attestation binds only the seed fingerprint and the capsule
//! hash. This module binds the rest of the genesis state once the anchor
//! transaction has a confirmed birthday.
//! Ceremony orchestration stays in `zns-keygen`; this is the canonical record.

use serde::Deserialize;
use thiserror::Error;
use zcash_protocol::consensus::NetworkType;

use crate::attestation::REPORT_DATA_LEN;

/// Domain separation for [`genesis_report_data`].
pub const GENESIS_DOMAIN: &[u8] = b"ZNS_GENESIS_V1";

/// Fixed layout of [`canonical_encoding`]:
/// version (4) || network (1) || fingerprint (32) || capsule hash (32)
/// || anchor txid (32) || birthday (4).
pub const GENESIS_ENCODING_LEN: usize = 4 + 1 + 32 + 32 + 32 + 4;

/// Which Zcash network the genesis anchor was mined on.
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

/// Regtest has no id: a regtest mint has no device, so it attests no
/// genesis. The refused network is the error.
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

/// The genesis facts a later guest must recognize before it adopts the seed.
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
    /// The record of a finished ceremony. The anchor txid stays in display
    /// order, as the custody manifest and the published document write it.
    pub fn new(
        network: NetworkId,
        seed_fingerprint: [u8; 32],
        capsule_hash: [u8; 32],
        anchor: &Anchor,
    ) -> Self {
        Self {
            version: 1,
            network,
            seed_fingerprint,
            capsule_hash,
            anchor_txid: anchor.txid,
            birthday: anchor.birthday,
        }
    }
}

/// Little-endian fixed fields. No length prefixes and no omitted values.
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

/// `BLAKE2b-512(b"ZNS_GENESIS_V1" || canonical_encoding(record))`.
///
/// The result is the 64-byte `report_data` for a second SNP attestation,
/// requested after the anchor's birthday is confirmed.
pub fn genesis_report_data(record: &GenesisRecord) -> [u8; REPORT_DATA_LEN] {
    let encoding = canonical_encoding(record);
    let mut input = Vec::with_capacity(GENESIS_DOMAIN.len() + encoding.len());
    input.extend_from_slice(GENESIS_DOMAIN);
    input.extend_from_slice(&encoding);
    crate::blake2b::<REPORT_DATA_LEN>(&input)
}

/// `zns_genesis_record.json`: the record in display form, with the
/// attestation report that binds [`genesis_report_data`].
pub fn document(record: &GenesisRecord, report: &[u8]) -> Vec<u8> {
    let network = crate::network_label(record.network.into());
    serde_json::to_vec_pretty(&serde_json::json!({
        "version": record.version,
        "network": network,
        "seed_fingerprint": hex::encode(record.seed_fingerprint),
        "capsule_hash": hex::encode(record.capsule_hash),
        // Display order, as the record holds it.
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

/// Why a manifest's anchor fields were refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AnchorError {
    #[error("is invalid: {0}")]
    Invalid(String),
    #[error("has no anchor txid")]
    NoAnchorTxid,
    #[error("txid is not hex")]
    TxidNotHex,
    #[error("txid is not 32 bytes")]
    TxidLength,
    #[error("has no birthday")]
    NoBirthday,
}

/// Where the Registry starts, as the custody manifest records it: the
/// anchor transaction and the height it was mined at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Display order, as the file writes it: `Transaction::txid`'s
    /// `Display`.
    pub txid: [u8; 32],
    pub birthday: u32,
}

impl Anchor {
    /// Reads `anchor_txid` and `birthday` out of a manifest's text. Other
    /// fields are ignored.
    pub fn read(text: &str) -> Result<Self, AnchorError> {
        #[derive(Deserialize)]
        struct Raw {
            anchor_txid: Option<String>,
            birthday: Option<u32>,
        }
        let raw: Raw =
            toml::from_str(text).map_err(|error| AnchorError::Invalid(error.to_string()))?;
        let txid = raw
            .anchor_txid
            .filter(|txid| !txid.trim().is_empty())
            .ok_or(AnchorError::NoAnchorTxid)?;
        let birthday = raw.birthday.ok_or(AnchorError::NoBirthday)?;
        let txid = hex::decode(txid.trim())
            .map_err(|_| AnchorError::TxidNotHex)?
            .try_into()
            .map_err(|_| AnchorError::TxidLength)?;
        Ok(Self { txid, birthday })
    }
}
