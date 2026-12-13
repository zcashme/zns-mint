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

pub struct SealingKey {
    bytes: [u8; 32],
    sealed_to: SealedTo,
}

impl SealingKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self {
            bytes,
            sealed_to: SealedTo::Measurement,
        }
    }

    pub fn sealed_to(&self) -> SealedTo {
        self.sealed_to
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.bytes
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
        self.bytes.zeroize();
    }
}

#[cfg(feature = "non-tee")]
const DEV_SEALING_DOMAIN: &[u8] = b"ZNS_DEV/sealing-key/v1";

#[cfg(feature = "non-tee")]
pub fn dev_sealing_key() -> SealingKey {
    use sha2::{Digest, Sha256};

    SealingKey::new(Sha256::digest(DEV_SEALING_DOMAIN).into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedTo {
    Measurement,
    IdKey,
}

impl SealedTo {
    #[cfg(target_os = "linux")]
    pub fn for_this_launch() -> Result<Self, TeeError> {
        use sev::firmware::guest::{AttestationReport, Firmware};
        use sev::parser::ByteParser;

        let mut firmware = Firmware::open()
            .map_err(|e| guest_open_error(e, "firmware open", TeeError::Attestation))?;
        let bytes = firmware
            .get_report(None, Some([0; 64]), None)
            .map_err(|e| TeeError::Attestation(format!("SEV-SNP get_report: {e}")))?;
        let report = AttestationReport::from_bytes(&bytes)
            .map_err(|e| TeeError::Attestation(format!("parse own report: {e}")))?;
        if report.id_key_digest == [0; 48] {
            Ok(Self::Measurement)
        } else {
            Ok(Self::IdKey)
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn for_this_launch() -> Result<Self, TeeError> {
        Err(TeeError::Unavailable)
    }
}

pub fn sealing_tcb() -> sev::firmware::host::TcbVersion {
    sev::firmware::host::TcbVersion::new(None, 9, 0, 28, 21)
}

#[cfg(target_os = "linux")]
pub fn derive_sealing_key(sealed_to: SealedTo) -> Result<SealingKey, TeeError> {
    use sev::firmware::guest::{DerivedKey, Firmware, GuestFieldSelect};

    let mut firmware =
        Firmware::open().map_err(|e| guest_open_error(e, "firmware open", TeeError::SealingKey))?;
    let mut guest_fields = GuestFieldSelect::default();
    guest_fields.set_guest_policy(true);
    let request = match sealed_to {
        SealedTo::Measurement => {
            guest_fields.set_measurement(true);
            DerivedKey::new(false, guest_fields, 0, 0, 0, None)
        }
        SealedTo::IdKey => {
            let tcb = id_key_tcb(&mut firmware)?;
            guest_fields.set_tcb_version(true);
            DerivedKey::new(false, guest_fields, 0, 0, tcb, None)
        }
    };
    firmware
        .get_derived_key(Some(1), request)
        .map(|bytes| SealingKey { bytes, sealed_to })
        .map_err(|e| TeeError::SealingKey(format!("SEV-SNP get_derived_key: {e}")))
}

#[cfg(target_os = "linux")]
pub(crate) fn require_own_id_key(
    seed: &secrecy::Secret<[u8; crate::capsule::SEED_LEN]>,
) -> Result<(), TeeError> {
    use sev::firmware::guest::{AttestationReport, Firmware};
    use sev::parser::ByteParser;

    let mut firmware =
        Firmware::open().map_err(|e| guest_open_error(e, "firmware open", TeeError::SealingKey))?;
    let bytes = firmware
        .get_report(None, Some([0; 64]), None)
        .map_err(|e| TeeError::SealingKey(format!("SEV-SNP get_report: {e}")))?;
    let report = AttestationReport::from_bytes(&bytes)
        .map_err(|e| TeeError::SealingKey(format!("parse own report: {e}")))?;
    if report.id_key_digest == crate::id_key::IdKey::from_seed(seed).digest() {
        return Ok(());
    }
    Err(TeeError::SealingKey(
        "ID key sealing: this launch's ID key is not the seed's own".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn require_own_id_key(
    _seed: &secrecy::Secret<[u8; crate::capsule::SEED_LEN]>,
) -> Result<(), TeeError> {
    Err(TeeError::Unavailable)
}

#[cfg(target_os = "linux")]
fn id_key_tcb(firmware: &mut sev::firmware::guest::Firmware) -> Result<u64, TeeError> {
    use sev::firmware::guest::AttestationReport;
    use sev::parser::ByteParser;
    use sev::Generation;

    let refuse = |reason: &str| TeeError::SealingKey(format!("ID key sealing: {reason}"));
    let bytes = firmware
        .get_report(None, Some([0; 64]), None)
        .map_err(|e| refuse(&format!("SEV-SNP get_report: {e}")))?;
    let report = AttestationReport::from_bytes(&bytes)
        .map_err(|e| refuse(&format!("parse own report: {e}")))?;
    if report.id_key_digest == [0; 48] {
        return Err(refuse("the guest was launched without an ID block"));
    }
    if report.key_info.author_key_en() {
        return Err(refuse("the guest was launched with an author key"));
    }
    let family = report
        .cpuid_fam_id
        .ok_or_else(|| refuse("own report has no CPU family"))?;
    let model = report
        .cpuid_mod_id
        .ok_or_else(|| refuse("own report has no CPU model"))?;
    let generation = Generation::try_from((family, model))
        .map_err(|e| refuse(&format!("CPU family {family:#x} model {model:#x}: {e}")))?;
    let tcb = sealing_tcb()
        .to_bytes_with(generation)
        .map_err(|e| refuse(&format!("encode TCB: {e}")))?;
    Ok(u64::from_le_bytes(tcb))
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
pub fn derive_sealing_key(_sealed_to: SealedTo) -> Result<SealingKey, TeeError> {
    Err(TeeError::Unavailable)
}

#[cfg(not(target_os = "linux"))]
pub fn get_attestation(_report_data: &[u8; 64]) -> Result<Attestation, TeeError> {
    Err(TeeError::Unavailable)
}
