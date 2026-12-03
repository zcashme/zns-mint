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

/// The network a mint serves, as its published documents name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl Network {
    pub fn label(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }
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
    network: Network,
    treasury_ua: &str,
    registry_ufvk: &str,
    mode: Mode<'_>,
) -> Vec<u8> {
    let (mode, report) = match mode {
        Mode::Hardware { report } => ("hardware", Some(hex::encode(report))),
        Mode::Dev => ("dev", None),
    };
    serde_json::to_vec_pretty(&serde_json::json!({
        "network": network.label(),
        "mode": mode,
        "treasury_ua": treasury_ua,
        "registry_ufvk": registry_ufvk,
        "report": report,
    }))
    .expect("a JSON object of strings serializes")
}
