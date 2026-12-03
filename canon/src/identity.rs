//! The mint's published identity: the Treasury address and the Registry
//! UFVK, bound to the attestation report that vouches for them.
//!
//! An external verifier recomputes [`report_data`] from the published
//! strings and checks it against the report inside [`document`].

use zcash_protocol::consensus::NetworkType;

/// The 64-byte attestation `report_data`: BLAKE2b-512 of
/// `treasury_ua || "||" || registry_ufvk`.
pub fn report_data(treasury_ua: &str, registry_ufvk: &str) -> [u8; 64] {
    let input = [treasury_ua.as_bytes(), b"||", registry_ufvk.as_bytes()].concat();
    crate::blake2b::<64>(&input)
}

/// How the mint vouches for its identity.
#[derive(Clone, Copy, Debug)]
pub enum Mode<'a> {
    /// A hardware build: the SEV-SNP report that binds [`report_data`].
    Hardware { report: &'a [u8] },
    /// A `non-tee` build: no report, and the document says so.
    Dev,
}

/// `zns_mint_identity.json`: `"mode": "hardware"` with the report in hex,
/// or `"mode": "dev"` with a null report.
pub fn document(
    network: NetworkType,
    treasury_ua: &str,
    registry_ufvk: &str,
    mode: Mode<'_>,
) -> Vec<u8> {
    let (mode, report) = match mode {
        Mode::Hardware { report } => ("hardware", Some(hex::encode(report))),
        Mode::Dev => ("dev", None),
    };
    serde_json::to_vec_pretty(&serde_json::json!({
        "network": crate::network_label(network),
        "mode": mode,
        "treasury_ua": treasury_ua,
        "registry_ufvk": registry_ufvk,
        "report": report,
    }))
    .expect("a JSON object of strings serializes")
}
