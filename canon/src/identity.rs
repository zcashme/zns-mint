use zcash_protocol::consensus::NetworkType;

pub fn report_data(treasury_ua: &str, registry_ufvk: &str) -> [u8; 64] {
    let input = [treasury_ua.as_bytes(), b"||", registry_ufvk.as_bytes()].concat();
    crate::blake2b::<64>(&input)
}

#[derive(Clone, Copy, Debug)]
pub enum Mode<'a> {
    Hardware { report: &'a [u8] },
    Dev,
}

impl Mode<'_> {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Hardware { .. } => "hardware",
            Mode::Dev => "dev",
        }
    }
}

pub fn document(
    network: NetworkType,
    treasury_ua: &str,
    registry_ufvk: &str,
    mode: Mode<'_>,
) -> Vec<u8> {
    let report = match mode {
        Mode::Hardware { report } => Some(hex::encode(report)),
        Mode::Dev => None,
    };
    serde_json::to_vec_pretty(&serde_json::json!({
        "network": crate::network_label(network),
        "mode": mode.label(),
        "treasury_ua": treasury_ua,
        "registry_ufvk": registry_ufvk,
        "report": report,
    }))
    .expect("a JSON object of strings serializes")
}
