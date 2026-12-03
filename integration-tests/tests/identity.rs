//! The mint's published identity: `tests/fixtures/identity/vectors.json`.

mod support;

use serde::Deserialize;
use zns_canon::identity;

#[derive(Deserialize)]
struct Vectors {
    report_data: Vec<ReportData>,
    document: Vec<Document>,
}

#[derive(Deserialize)]
struct ReportData {
    name: String,
    treasury_ua: String,
    registry_ufvk: String,
    report_data: String,
}

#[derive(Deserialize)]
struct Document {
    name: String,
    network: String,
    treasury_ua: String,
    registry_ufvk: String,
    report: Option<String>,
    document: String,
}

#[test]
fn report_data() {
    for v in support::load::<Vectors>("identity").report_data {
        let got = identity::report_data(&v.treasury_ua, &v.registry_ufvk);
        assert_eq!(hex::encode(got), v.report_data, "{}", v.name);
    }
}

#[test]
fn document() {
    for v in support::load::<Vectors>("identity").document {
        let report = v.report.map(|r| hex::decode(r).expect("report hex"));
        let got = identity::document(
            &v.network,
            &v.treasury_ua,
            &v.registry_ufvk,
            report.as_deref(),
        );
        assert_eq!(
            String::from_utf8(got).expect("utf-8"),
            v.document,
            "{}",
            v.name
        );
    }
}
