use std::fs;

use zcash_protocol::consensus::Parameters as _;
use zns_canon::custody::{self, Manifest};
#[cfg(not(feature = "non-tee"))]
use zns_canon::genesis::{self, GenesisRecord, NetworkId};
#[cfg(not(feature = "non-tee"))]
use zns_canon::sealing::get_attestation;

use crate::registry::Registry;
use crate::zcash::CanonicalBlockSource;
use crate::NETWORK;

pub(super) fn require_established_ceremony(registry: &Registry) {
    assert!(
        registry.anchors_adopted(),
        "FATAL: the ceremony's anchors were not adopted"
    );
}

#[cfg(all(not(feature = "regtest"), not(feature = "non-tee")))]
const GENESIS_RECORD_FILE: &str = "zns_genesis_record.json";

#[cfg(not(feature = "non-tee"))]
pub(super) fn write_genesis_statement(capsule_hash: [u8; 32], manifest: &Manifest) {
    let record = GenesisRecord::new(
        NetworkId::try_from(NETWORK.network_type())
            .expect("regtest turns on non-tee, which compiles the genesis statement out"),
        manifest,
        capsule_hash,
    );
    let report_data = genesis::genesis_report_data(&record);
    let attestation = get_attestation(&report_data)
        .expect("FATAL: failed to obtain the genesis attestation report");
    let document = genesis::document(&record, attestation.as_bytes());
    fs::write(GENESIS_RECORD_FILE, &document)
        .unwrap_or_else(|error| panic!("FATAL: failed to write {GENESIS_RECORD_FILE}: {error}"));
    tracing::info!(
        txid = %manifest.anchor_txid,
        birthday = record.birthday,
        "boot: genesis attestation written"
    );
}

pub(super) fn load_manifest() -> Manifest {
    let text = fs::read_to_string(custody::PATH)
        .unwrap_or_else(|error| panic!("FATAL: cannot read {}: {error}", custody::PATH));
    let manifest: Manifest = text
        .parse()
        .unwrap_or_else(|error| panic!("FATAL: {} {error}", custody::PATH));
    assert_eq!(
        manifest.network,
        NETWORK.network_type(),
        "FATAL: {} network does not match {} build",
        custody::PATH,
        zns_canon::network_label(NETWORK.network_type())
    );
    manifest
}

pub(super) async fn require_anchor_on_chain(source: &CanonicalBlockSource, manifest: &Manifest) {
    let Manifest {
        anchor_txid,
        birthday,
        ..
    } = *manifest;
    let block = source
        .canonical_block(birthday)
        .await
        .unwrap_or_else(|error| {
            panic!("FATAL: cannot fetch block at the manifest birthday {birthday}: {error}")
        });
    assert!(
        block.vtx().iter().any(|tx| tx.txid() == anchor_txid),
        "FATAL: ceremony anchor {anchor_txid} is not mined at the manifest birthday {birthday}"
    );
    tracing::info!(
        txid = %anchor_txid,
        birthday = u32::from(birthday),
        "boot: ceremony anchor verified on chain"
    );
}
