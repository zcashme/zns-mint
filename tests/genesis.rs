//! The genesis document: `vectors/genesis/vectors.json`.

use zns_vectors as vectors;

use serde::Deserialize;
use zns_canon::genesis::{self, genesis_report_data, Anchor, GenesisRecord, NetworkId};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    document: vectors::Cases<Document>,
}

/// One finished ceremony, from the custody manifest's anchor to what boot
/// publishes and attests.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    source: String,
    manifest: String,
    network: String,
    seed_fingerprint: String,
    capsule_hash: String,
    report: String,
    report_data: String,
    document: String,
}

#[test]
fn document() {
    for v in vectors::load::<Vectors>("genesis").document {
        let anchor = Anchor::read(&v.manifest)
            .unwrap_or_else(|e| panic!("{}: manifest anchor: {e}", v.name));
        let network = match v.network.as_str() {
            "mainnet" => NetworkId::Mainnet,
            "testnet" => NetworkId::Testnet,
            other => panic!("{}: no genesis network {other}", v.name),
        };
        let record = GenesisRecord::new(
            network,
            vectors::hex32(&v.seed_fingerprint),
            vectors::hex32(&v.capsule_hash),
            &anchor,
        );
        assert_eq!(
            hex::encode(genesis_report_data(&record)),
            v.report_data,
            "{} ({}): report_data",
            v.name,
            v.source
        );
        let report = hex::decode(&v.report).expect("report hex");
        let got = genesis::document(&record, &report);
        assert_eq!(
            String::from_utf8(got).expect("utf-8"),
            v.document,
            "{} ({})",
            v.name,
            v.source
        );
    }
}
