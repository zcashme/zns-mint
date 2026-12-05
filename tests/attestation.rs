//! The SEV-SNP verifier: `vectors/attestation/vectors.json`.

use zns_vectors as vectors;

use serde::Deserialize;
use sev::certs::snp::{builtin, Certificate};
use sev::firmware::guest::{AttestationReport, GuestPolicy, KeyInfo};
use sev::parser::ByteParser;
use zns_canon::attestation::{require_launch, verify_vcek_report};
use zns_vectors::Expect;

const CONTRACT: &str = "attestation";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    report: String,
    vcek: String,
    signature: vectors::Cases<Signature>,
    launch: vectors::Cases<Launch>,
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
    policy: vectors::HexU64,
    family: vectors::HexU8,
    model: vectors::HexU8,
    snp: vectors::HexU8,
    expect: Expect,
}

fn report_bytes(v: &Vectors) -> Vec<u8> {
    hex::decode(vectors::artefact(CONTRACT, &v.report)).expect("report hex")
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
    let v: Vectors = vectors::load(CONTRACT);
    vectors::require_both_sides(CONTRACT, v.signature.iter().map(|c| &c.expect));
    let vcek = Certificate::from_der(&vectors::artefact(CONTRACT, &v.vcek)).expect("VCEK");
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
        vectors::verdict(&case.name, &case.source, &case.expect, result);
    }
}

#[test]
fn launch() {
    let v: Vectors = vectors::load(CONTRACT);
    vectors::require_both_sides(CONTRACT, v.launch.iter().map(|c| &c.expect));
    let bytes = report_bytes(&v);
    for case in &v.launch {
        let mut report = AttestationReport::from_bytes(&bytes).expect("report parses");
        report.policy = GuestPolicy::from(case.policy.0);
        report.cpuid_fam_id = Some(case.family.0);
        report.cpuid_mod_id = Some(case.model.0);
        report.reported_tcb.snp = case.snp.0;
        let result = require_launch(&report);
        vectors::verdict(&case.name, &case.source, &case.expect, result);
    }
}
