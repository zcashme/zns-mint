//! The genesis document: `vectors/genesis/vectors.json`.

use zns_vectors as vectors;

use serde::Deserialize;
use zns_canon::custody::Manifest;
use zns_canon::genesis::{self, genesis_report_data, GenesisRecord, NetworkId};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    document: vectors::Cases<Document>,
}

/// One finished ceremony, from the custody manifest to what boot publishes
/// and attests.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    source: String,
    manifest: String,
    capsule_hash: String,
    report: String,
    report_data: String,
    document: String,
}

#[test]
fn document() {
    for v in vectors::load::<Vectors>("genesis").document {
        let manifest: Manifest = v
            .manifest
            .parse()
            .unwrap_or_else(|e| panic!("{}: manifest: {e}", v.name));
        let network = NetworkId::try_from(manifest.network)
            .unwrap_or_else(|other| panic!("{}: no genesis network {other:?}", v.name));
        let record = GenesisRecord::new(network, &manifest, vectors::hex32(&v.capsule_hash));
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
