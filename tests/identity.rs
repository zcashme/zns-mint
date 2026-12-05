//! The mint's published identity: `vectors/identity/vectors.json`.

use zns_vectors as vectors;

use serde::Deserialize;
use zcash_protocol::consensus::NetworkType;
use zns_canon::identity::{self, Mode};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    report_data: vectors::Cases<ReportData>,
    document: vectors::Cases<Document>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportData {
    name: String,
    source: String,
    treasury_ua: String,
    registry_ufvk: String,
    report_data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    source: String,
    network: String,
    treasury_ua: String,
    registry_ufvk: String,
    report: Option<String>,
    document: String,
}

#[test]
fn report_data() {
    for v in vectors::load::<Vectors>("identity").report_data {
        let got = identity::report_data(&v.treasury_ua, &v.registry_ufvk);
        assert_eq!(hex::encode(got), v.report_data, "{} ({})", v.name, v.source);
    }
}

#[test]
fn document() {
    for v in vectors::load::<Vectors>("identity").document {
        let network = match v.network.as_str() {
            "mainnet" => NetworkType::Main,
            "testnet" => NetworkType::Test,
            "regtest" => NetworkType::Regtest,
            other => panic!("{}: no network {other}", v.name),
        };
        let report = v.report.map(|r| hex::decode(r).expect("report hex"));
        let mode = match &report {
            Some(report) => Mode::Hardware { report },
            None => Mode::Dev,
        };
        let got = identity::document(network, &v.treasury_ua, &v.registry_ufvk, mode);
        assert_eq!(
            String::from_utf8(got).expect("utf-8"),
            v.document,
            "{} ({})",
            v.name,
            v.source
        );
    }
}
