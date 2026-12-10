//! The ceremony facts boot trusts: the custody manifest, its anchor on
//! chain, and the genesis statement that attests it.
use std::fs;

use zcash_primitives::block::Block;
use zcash_protocol::consensus::BlockHeight;
#[cfg(not(feature = "non-tee"))]
use zcash_protocol::consensus::Parameters as _;
use zcash_protocol::TxId;
use zns_canon::custody;
use zns_canon::genesis::Anchor;
#[cfg(not(feature = "non-tee"))]
use zns_canon::genesis::{self, GenesisRecord, NetworkId};
#[cfg(not(feature = "non-tee"))]
use zns_canon::sealing::get_attestation;

use super::network_label;
use crate::registry::Registry;
use crate::zcash;
#[cfg(not(feature = "non-tee"))]
use crate::NETWORK;

/// The ceremony's anchors were adopted. The live set may sit below
/// standing size after a Registry spend that seated no successor.
pub(super) fn require_established_ceremony(registry: &Registry) {
    assert!(
        registry.anchors_adopted(),
        "FATAL: the ceremony's anchors were not adopted"
    );
}

/// Genesis facts and the hex-encoded SNP report, one file. `keys/` is
/// read-only in production, so this stays in the working directory.
#[cfg(all(not(feature = "regtest"), not(feature = "non-tee")))]
const GENESIS_RECORD_FILE: &str = "zns_genesis_record.json";

/// Attests the ceremony anchor after the seed is gone. `non-tee` builds
/// skip this: no device.
#[cfg(not(feature = "non-tee"))]
pub(super) fn write_genesis_statement(
    capsule_hash: [u8; 32],
    fingerprint: [u8; 32],
    anchor: &Anchor,
) {
    let record = GenesisRecord::new(
        NetworkId::try_from(NETWORK.network_type())
            .expect("regtest turns on non-tee, which compiles the genesis statement out"),
        fingerprint,
        capsule_hash,
        anchor,
    );
    let report_data = genesis::genesis_report_data(&record);
    let attestation = get_attestation(&report_data)
        .expect("FATAL: failed to obtain the genesis attestation report");
    let document = genesis::document(&record, attestation.as_bytes());
    // One file, like the identity document. A torn write is a partial file.
    fs::write(GENESIS_RECORD_FILE, &document)
        .unwrap_or_else(|error| panic!("FATAL: failed to write {GENESIS_RECORD_FILE}: {error}"));
    tracing::info!(
        txid = %anchor_txid(anchor),
        birthday = record.birthday,
        "boot: genesis attestation written"
    );
}

/// Reads `keys/zns_custody_manifest.toml`. Missing, malformed, a non-hex
/// txid, or another network's manifest refuses boot: the manifest is the
/// only record of which transaction anchored the mint, and a missing file
/// must not silently skip the anchor check.
pub(super) fn load_manifest() -> (custody::Custody, Anchor) {
    let text = fs::read_to_string(custody::PATH)
        .unwrap_or_else(|error| panic!("FATAL: cannot read {}: {error}", custody::PATH));
    let anchor =
        Anchor::read(&text).unwrap_or_else(|error| panic!("FATAL: {} {error}", custody::PATH));
    let custody = custody::Custody::read(&text)
        .unwrap_or_else(|error| panic!("FATAL: {} {error}", custody::PATH));
    assert_eq!(
        custody.network,
        network_label(),
        "FATAL: {} network does not match {} build",
        custody::PATH,
        network_label()
    );
    (custody, anchor)
}

/// Internal order, for `tx.txid()` equality in the chain check. The file
/// holds display order: `from_hex` inverts it, `from_bytes` would not.
fn anchor_txid(anchor: &Anchor) -> TxId {
    TxId::from_hex(&hex::encode(anchor.txid)).expect("32 bytes are a txid")
}

/// The anchor, verified against the chain: the stored txid must be
/// mined at the manifest birthday. A fabricated (birthday, txid) pair
/// refuses boot here.
pub(super) async fn require_anchor_on_chain(
    fetch_block: impl AsyncFnOnce(BlockHeight) -> Result<Block, zcash::TransportError>,
    anchor: &Anchor,
) {
    let birthday = BlockHeight::from_u32(anchor.birthday);
    let anchor = anchor_txid(anchor);
    let block = fetch_block(birthday).await.unwrap_or_else(|error| {
        panic!("FATAL: cannot fetch block at the manifest birthday {birthday}: {error}")
    });
    assert!(
        block.vtx().iter().any(|tx| tx.txid() == anchor),
        "FATAL: ceremony anchor {anchor} is not mined at the manifest birthday {birthday}"
    );
    tracing::info!(
        txid = %anchor,
        birthday = u32::from(birthday),
        "boot: ceremony anchor verified on chain"
    );
}
