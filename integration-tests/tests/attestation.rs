//! The SEV-SNP verifier: `tests/fixtures/attestation/vectors.json`.

mod support;

use serde::Deserialize;
use sev::certs::snp::{builtin, Certificate};
use sev::firmware::guest::{AttestationReport, GuestPolicy, KeyInfo};
use sev::parser::ByteParser;
use support::Expect;
use zns_canon::attestation::{require_launch, verify_vcek_report};

const CONTRACT: &str = "attestation";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    report: String,
    vcek: String,
    signature: support::Cases<Signature>,
    launch: support::Cases<Launch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    name: String,
    source: String,
    ask: String,
    flip: Option<Flip>,
    key_info: Option<u32>,
    expect: Expect,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flip {
    byte: usize,
    mask: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    name: String,
    source: String,
    policy: String,
    family: String,
    model: String,
    snp: String,
    expect: Expect,
}

fn number(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16)
        .unwrap_or_else(|e| panic!("not a hex number {s}: {e}"))
}

fn report_bytes(v: &Vectors) -> Vec<u8> {
    hex::decode(support::fixture(CONTRACT, &v.report)).expect("report hex")
}

fn ask(generation: &str) -> Certificate {
    match generation {
        "milan" => builtin::milan::ask(),
        "turin" => builtin::turin::ask(),
        other => panic!("no pinned ASK for {other}"),
    }
    .expect("pinned ASK")
}

#[test]
fn signature() {
    let v: Vectors = support::load(CONTRACT);
    support::require_both_sides(CONTRACT, v.signature.iter().map(|c| &c.expect));
    let vcek = Certificate::from_der(&support::fixture(CONTRACT, &v.vcek)).expect("VCEK");
    for case in &v.signature {
        let mut bytes = report_bytes(&v);
        if let Some(flip) = &case.flip {
            bytes[flip.byte] ^= flip.mask;
        }
        let mut report = AttestationReport::from_bytes(&bytes).expect("report parses");
        if let Some(bits) = case.key_info {
            report.key_info = KeyInfo::from(bits);
        }
        let result = verify_vcek_report(&report, &ask(&case.ask), &vcek);
        support::verdict(&case.name, &case.source, &case.expect, result);
    }
}

#[test]
fn launch() {
    let v: Vectors = support::load(CONTRACT);
    support::require_both_sides(CONTRACT, v.launch.iter().map(|c| &c.expect));
    let bytes = report_bytes(&v);
    for case in &v.launch {
        let mut report = AttestationReport::from_bytes(&bytes).expect("report parses");
        report.policy = GuestPolicy::from(number(&case.policy));
        report.cpuid_fam_id = Some(number(&case.family) as u8);
        report.cpuid_mod_id = Some(number(&case.model) as u8);
        report.reported_tcb.snp = number(&case.snp) as u8;
        let result = require_launch(&report);
        support::verdict(&case.name, &case.source, &case.expect, result);
    }
}
