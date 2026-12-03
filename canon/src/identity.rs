//! The mint's published identity: the Treasury address and the Registry
//! UFVK, bound to the attestation report that vouches for them.
//!
//! An external verifier recomputes [`report_data`] from the published
//! strings and checks it against the report inside [`document`].

/// The 64-byte attestation `report_data`: BLAKE2b-512 of
/// `treasury_ua || "||" || registry_ufvk`.
pub fn report_data(treasury_ua: &str, registry_ufvk: &str) -> [u8; 64] {
    let mut hasher = blake2b_simd::State::new();
    hasher.update(treasury_ua.as_bytes());
    hasher.update(b"||");
    hasher.update(registry_ufvk.as_bytes());
    *hasher.finalize().as_array()
}

/// `zns_mint_identity.json`. A hardware build passes its attestation report
/// and the document says `"mode": "hardware"`; a `non-tee` build has no
/// report, passes `None`, and the document says `"mode": "dev"` with a null
/// report.
pub fn document(
    network: &str,
    treasury_ua: &str,
    registry_ufvk: &str,
    report: Option<&[u8]>,
) -> Vec<u8> {
    serde_json::to_vec_pretty(&serde_json::json!({
        "network": network,
        "mode": if report.is_some() { "hardware" } else { "dev" },
        "treasury_ua": treasury_ua,
        "registry_ufvk": registry_ufvk,
        "report": report.map(hex::encode),
    }))
    .expect("a JSON object of strings serializes")
}
