use thiserror::Error;

#[derive(Debug, Error)]
pub enum TeeError {
    #[error("TEE sealing-key derivation failed: {0}")]
    SealingKey(String),

    #[error("TEE attestation report generation failed: {0}")]
    Attestation(String),

    #[error("TEE not available on this platform")]
    Unavailable,
}

#[derive(Clone, Debug)]
pub struct Attestation {
    bytes: Vec<u8>,
}

impl Attestation {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct SealingKey([u8; 32]);

impl SealingKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SealingKey(REDACTED)")
    }
}

impl Drop for SealingKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[cfg(feature = "non-tee")]
const DEV_SEALING_DOMAIN: &[u8] = b"ZNS_DEV/sealing-key/v1";

#[cfg(feature = "non-tee")]
pub fn dev_sealing_key() -> SealingKey {
    use sha2::{Digest, Sha256};

    SealingKey::new(Sha256::digest(DEV_SEALING_DOMAIN).into())
}

#[cfg(target_os = "linux")]
pub fn derive_sealing_key() -> Result<SealingKey, TeeError> {
    use sev::firmware::guest::{DerivedKey, Firmware, GuestFieldSelect};

    let mut firmware =
        Firmware::open().map_err(|e| guest_open_error(e, "firmware open", TeeError::SealingKey))?;
    let mut guest_fields = GuestFieldSelect::default();
    guest_fields.set_guest_policy(true);
    guest_fields.set_measurement(true);
    let request = DerivedKey::new(false, guest_fields, 0, 0, 0, None);
    firmware
        .get_derived_key(Some(1), request)
        .map(SealingKey::new)
        .map_err(|e| TeeError::SealingKey(format!("SEV-SNP get_derived_key: {e}")))
}

#[cfg(target_os = "linux")]
fn guest_open_error(
    e: std::io::Error,
    operation: &str,
    operational: fn(String) -> TeeError,
) -> TeeError {
    use std::io::ErrorKind;

    if e.kind() == ErrorKind::NotFound {
        TeeError::Unavailable
    } else {
        operational(format!("SEV-SNP {operation}: {e}"))
    }
}

#[cfg(target_os = "linux")]
pub fn get_attestation(report_data: &[u8; 64]) -> Result<Attestation, TeeError> {
    use sev::firmware::guest::Firmware;

    let mut firmware = Firmware::open()
        .map_err(|e| guest_open_error(e, "firmware open", TeeError::Attestation))?;
    let bytes = firmware
        .get_report(None, Some(*report_data), None)
        .map_err(|e| TeeError::Attestation(format!("SEV-SNP get_report: {e}")))?;
    Ok(Attestation::new(bytes))
}

#[cfg(not(target_os = "linux"))]
pub fn derive_sealing_key() -> Result<SealingKey, TeeError> {
    Err(TeeError::Unavailable)
}

#[cfg(not(target_os = "linux"))]
pub fn get_attestation(_report_data: &[u8; 64]) -> Result<Attestation, TeeError> {
    Err(TeeError::Unavailable)
}
