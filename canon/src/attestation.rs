use sev::certs::snp::ca::Chain as CaChain;
use sev::certs::snp::{builtin, Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;
#[cfg(target_os = "linux")]
use sev::firmware::guest::Firmware;
use sev::firmware::host::TcbVersion;
use sev::parser::ByteParser;
use sev::Generation;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

use zip32::fingerprint::SeedFingerprint;

const FINGERPRINT_LEN: usize = 32;

pub const REPORT_DATA_LEN: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttestationError {
    #[error("parse SEV-SNP attestation report: {0}")]
    Parse(String),

    #[error("{0}")]
    Endorsement(String),

    #[error("{0}")]
    Signature(String),

    #[error("attestation report_data mismatch")]
    ReportData,

    #[error("attestation measurement is all zeros")]
    ZeroMeasurement,

    #[error("attestation guest policy is {0:#x}")]
    LaunchPolicy(u64),

    #[error("attestation reported SNP TCB {snp:#x} is below the {product} minimum {minimum:#x}")]
    LowTcb {
        product: String,
        snp: u8,
        minimum: u8,
    },

    #[error("SEV-SNP attestation verification requires a Linux SNP guest")]
    Unavailable,
}

pub const LAUNCH_POLICY: u64 = 0x30000;

fn min_reported_snp(product: &str) -> Result<u8, String> {
    match product {
        "Milan" => Ok(0x1D),
        "Genoa" => Ok(0x1C),
        "Turin" => Ok(0x05),
        other => Err(format!("no SNP TCB floor for {other}")),
    }
}

pub struct Attestation {
    pub report_bytes: Vec<u8>,
    pub measurement: [u8; 48],
    pub guest_policy: u64,
    pub tcb_version: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub report_data: [u8; REPORT_DATA_LEN],
}

impl Attestation {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn verify_report_data(&self) -> Result<(), AttestationError> {
        let report = AttestationReport::from_bytes(&self.report_bytes)
            .map_err(|error| AttestationError::Parse(error.to_string()))?;
        if report.report_data != self.report_data {
            return Err(AttestationError::ReportData);
        }
        if report.measurement.iter().all(|byte| *byte == 0) {
            return Err(AttestationError::ZeroMeasurement);
        }
        Ok(())
    }
}

fn report_data(fingerprint: &SeedFingerprint, capsule_hash: &[u8; 32]) -> [u8; REPORT_DATA_LEN] {
    let mut input = Vec::with_capacity(FINGERPRINT_LEN + 32);
    input.extend_from_slice(&fingerprint.to_bytes());
    input.extend_from_slice(capsule_hash);

    crate::blake2b(&input)
}

pub fn request(capsule_bytes: &[u8], expected_fingerprint: &SeedFingerprint) -> Attestation {
    request_report_data(&report_data(
        expected_fingerprint,
        &crate::capsule::hash(capsule_bytes),
    ))
}

fn request_report_data(requested_report_data: &[u8; REPORT_DATA_LEN]) -> Attestation {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = requested_report_data;
        panic!("FATAL: SEV-SNP attestation requires a Linux SNP guest");
    }
    #[cfg(target_os = "linux")]
    {
        let mut firmware = Firmware::open().expect("FATAL: open /dev/sev-guest");
        let report_bytes = firmware
            .get_report(None, Some(*requested_report_data), None)
            .expect("FATAL: request SEV-SNP attestation report");
        let report = AttestationReport::from_bytes(&report_bytes)
            .expect("FATAL: parse SEV-SNP attestation report");
        require_launch(&report).unwrap_or_else(|error| panic!("FATAL: {error}"));
        let (ask, vcek) =
            fetch_endorsement(&report).unwrap_or_else(|error| panic!("FATAL: {error}"));
        verify_vcek_report(&report, &ask, &vcek)
            .expect("FATAL: attestation signature verification");

        let attestation = attestation_from_report(report_bytes, &report, *requested_report_data);
        attestation
            .verify_report_data()
            .unwrap_or_else(|error| panic!("FATAL: {error}"));
        attestation
    }
}

pub fn verify(
    capsule_bytes: &[u8],
    expected_fingerprint: &SeedFingerprint,
    report_bytes: Vec<u8>,
) -> Result<Attestation, AttestationError> {
    stored(
        report_bytes,
        &report_data(expected_fingerprint, &crate::capsule::hash(capsule_bytes)),
    )
}

pub fn stored(
    report_bytes: Vec<u8>,
    expected_report_data: &[u8; REPORT_DATA_LEN],
) -> Result<Attestation, AttestationError> {
    #[cfg(target_os = "linux")]
    {
        let report = AttestationReport::from_bytes(&report_bytes)
            .map_err(|error| AttestationError::Parse(error.to_string()))?;
        require_launch(&report)?;
        let (ask, vcek) = fetch_endorsement(&report).map_err(AttestationError::Endorsement)?;
        verify_vcek_report(&report, &ask, &vcek).map_err(AttestationError::Signature)?;
        let attestation = attestation_from_report(report_bytes, &report, *expected_report_data);
        attestation.verify_report_data()?;
        Ok(attestation)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = report_bytes;
        let _ = expected_report_data;
        Err(AttestationError::Unavailable)
    }
}

#[cfg(target_os = "linux")]
fn attestation_from_report(
    report_bytes: Vec<u8>,
    report: &AttestationReport,
    report_data: [u8; REPORT_DATA_LEN],
) -> Attestation {
    let tcb = report.current_tcb;
    Attestation {
        report_bytes,
        measurement: report.measurement,
        guest_policy: report.policy.into(),
        tcb_version: format!(
            "bootloader={} tee={} snp={} microcode={}",
            tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
        ),
        report_data,
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn verify_vcek_report(
    report: &AttestationReport,
    ask: &Certificate,
    vcek: &Certificate,
) -> Result<(), String> {
    vcek_signing_key(report)?;
    let chain = chain_under_pinned_ark(ask.clone(), vcek.clone())?;
    (&chain, report)
        .verify()
        .map_err(|e| format!("VCEK signature verification failed: {e}"))?;
    Ok(())
}

pub fn require_launch(report: &AttestationReport) -> Result<(), AttestationError> {
    let policy = u64::from(report.policy);
    if policy != LAUNCH_POLICY {
        return Err(AttestationError::LaunchPolicy(policy));
    }
    let product = kds_product(report).map_err(AttestationError::Endorsement)?;
    let minimum = min_reported_snp(product).map_err(AttestationError::Endorsement)?;
    if report.reported_tcb.snp < minimum {
        return Err(AttestationError::LowTcb {
            product: product.to_string(),
            snp: report.reported_tcb.snp,
            minimum,
        });
    }
    Ok(())
}

fn vcek_signing_key(report: &AttestationReport) -> Result<(), String> {
    if report.key_info.mask_chip_key() {
        return Err("attestation report signature is masked".into());
    }
    if report.key_info.signing_key() != 0 {
        return Err("attestation report was not signed by the VCEK".into());
    }
    if report.chip_id.iter().all(|byte| *byte == 0) {
        return Err("attestation report chip id is zero".into());
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn chain_under_pinned_ark(ask: Certificate, vcek: Certificate) -> Result<Chain, String> {
    let roots = [
        builtin::milan::ark(),
        builtin::genoa::ark(),
        builtin::turin::ark(),
    ];
    for root in roots {
        let ark = root.map_err(|e| format!("pinned AMD ARK: {e}"))?;
        let chain = Chain {
            ca: CaChain {
                ark,
                ask: ask.clone(),
            },
            vek: vcek.clone(),
        };
        if chain.verify().is_ok() {
            return Ok(chain);
        }
    }
    Err(
        "no pinned AMD ARK (Milan, Genoa, or Turin) verifies the chain: the ASK is not \
         signed by it, or the VCEK is not signed by the ASK"
            .into(),
    )
}

const KDS_ORIGIN: &str = "https://kdsintf.amd.com/vcek/v1";

const KDS_CACHE_DIR: &str = "/state/kds";

fn kds_product_name(family: u8, model: u8) -> Result<&'static str, String> {
    match Generation::try_from((family, model)) {
        Ok(Generation::Milan) => Ok("Milan"),
        Ok(Generation::Genoa) => Ok("Genoa"),
        Ok(Generation::Turin) => Ok("Turin"),
        Ok(generation) => Err(format!("no pinned AMD ARK for {}", generation.titlecase())),
        Err(error) => Err(format!(
            "attestation CPU family {family:#x} model {model:#x}: {error}"
        )),
    }
}

fn kds_product(report: &AttestationReport) -> Result<&'static str, String> {
    let family = report
        .cpuid_fam_id
        .ok_or("attestation report has no CPU family")?;
    let model = report
        .cpuid_mod_id
        .ok_or("attestation report has no CPU model")?;
    kds_product_name(family, model)
}

fn vcek_url(product: &str, chip_id: &[u8; 64], tcb: &TcbVersion) -> String {
    let mut url = format!(
        "{KDS_ORIGIN}/{product}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        hex::encode(chip_id),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode
    );
    if let Some(fmc) = tcb.fmc {
        url.push_str(&format!("&fmcSPL={fmc}"));
    }
    url
}

fn cert_chain_url(product: &str) -> String {
    format!("{KDS_ORIGIN}/{product}/cert_chain")
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn fetch_endorsement(report: &AttestationReport) -> Result<(Certificate, Certificate), String> {
    fetch_endorsement_cached(report, Path::new(KDS_CACHE_DIR), https_get)
}

fn fetch_endorsement_cached(
    report: &AttestationReport,
    cache_dir: &Path,
    get: impl Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<(Certificate, Certificate), String> {
    vcek_signing_key(report)?;
    let product = kds_product(report)?;
    let vcek_path = vcek_cache_path(cache_dir, product, &report.chip_id, &report.reported_tcb);
    let chain_path = chain_cache_path(cache_dir, product);

    if let (Ok(vcek_bytes), Ok(chain_bytes)) =
        (std::fs::read(&vcek_path), std::fs::read(&chain_path))
    {
        match endorsement_from_bytes(report, &vcek_bytes, &chain_bytes) {
            Ok(endorsement) => {
                tracing::info!(product, "using cached AMD KDS certificates");
                return Ok(endorsement);
            }
            Err(error) => {
                tracing::info!(%error, "cached AMD KDS certificates were rejected");
            }
        }
    }

    tracing::info!(product, "fetching VCEK and ASK from AMD KDS");
    let vcek_bytes = get(&vcek_url(product, &report.chip_id, &report.reported_tcb))?;
    let chain_bytes = get(&cert_chain_url(product))?;
    let endorsement = endorsement_from_bytes(report, &vcek_bytes, &chain_bytes)?;
    write_kds_cache(&vcek_path, &vcek_bytes, &chain_path, &chain_bytes);
    Ok(endorsement)
}

fn endorsement_from_bytes(
    report: &AttestationReport,
    vcek_bytes: &[u8],
    chain_bytes: &[u8],
) -> Result<(Certificate, Certificate), String> {
    let vcek = Certificate::from_der(vcek_bytes)
        .or_else(|_| Certificate::from_pem(vcek_bytes))
        .map_err(|error| format!("AMD KDS VCEK: {error}"))?;
    let chain_certs = pem_certificates(chain_bytes)?;
    let ask = ask_from_kds_chain(&chain_certs, &vcek)?;
    verify_vcek_report(report, &ask, &vcek)?;
    Ok((ask, vcek))
}

fn vcek_cache_path(
    cache_dir: &Path,
    product: &str,
    chip_id: &[u8; 64],
    tcb: &TcbVersion,
) -> PathBuf {
    let mut name = format!(
        "{product}-{}-bl{}-tee{}-snp{}-ucode{}",
        hex::encode(chip_id),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode
    );
    if let Some(fmc) = tcb.fmc {
        name.push_str(&format!("-fmc{fmc}"));
    }
    name.push_str(".vcek");
    cache_dir.join(name)
}

fn chain_cache_path(cache_dir: &Path, product: &str) -> PathBuf {
    cache_dir.join(format!("{product}-cert_chain.pem"))
}

fn write_kds_cache(vcek_path: &Path, vcek_bytes: &[u8], chain_path: &Path, chain_bytes: &[u8]) {
    if let Some(cache_dir) = vcek_path.parent() {
        if let Err(error) = std::fs::create_dir_all(cache_dir) {
            tracing::warn!(%error, "AMD KDS cache directory was not created");
            return;
        }
    }
    if let Err(error) = replace_cache_file(vcek_path, vcek_bytes) {
        tracing::warn!(%error, "AMD KDS VCEK was not cached");
    }
    if let Err(error) = replace_cache_file(chain_path, chain_bytes) {
        tracing::warn!(%error, "AMD KDS cert chain was not cached");
    }
}

fn replace_cache_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = cache_temp_path(path).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "AMD KDS cache path has no file name",
        )
    })?;
    if let Err(error) = write_cache_temp(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

fn write_cache_temp(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn cache_temp_path(dest: &Path) -> Option<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = dest.parent()?;
    let name = dest.file_name()?.to_string_lossy();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    Some(dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id())))
}

fn ask_from_kds_chain(
    chain_certs: &[Certificate],
    vcek: &Certificate,
) -> Result<Certificate, String> {
    let mut chain_error = String::from("AMD KDS cert chain contained no ASK");
    for ask in chain_certs {
        match chain_under_pinned_ark(ask.clone(), vcek.clone()) {
            Ok(_) => return Ok(ask.clone()),
            Err(error) => chain_error = error,
        }
    }
    Err(chain_error)
}

fn pem_certificates(bundle: &[u8]) -> Result<Vec<Certificate>, String> {
    let text =
        std::str::from_utf8(bundle).map_err(|_| "AMD KDS cert chain is not UTF-8".to_string())?;
    let mut certificates = Vec::new();
    for block in text.split("-----END CERTIFICATE-----") {
        let Some(start) = block.find("-----BEGIN CERTIFICATE-----") else {
            continue;
        };
        let pem = format!("{}-----END CERTIFICATE-----\n", &block[start..]);
        let certificate = Certificate::from_pem(pem.as_bytes())
            .map_err(|error| format!("AMD KDS certificate: {error}"))?;
        certificates.push(certificate);
    }
    if certificates.is_empty() {
        return Err("AMD KDS cert chain contained no certificates".into());
    }
    Ok(certificates)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn https_get(url: &str) -> Result<Vec<u8>, String> {
    let mut response = ureq::get(url)
        .config()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .call()
        .map_err(|error| format!("AMD KDS request failed: {error}"))?;
    let body = response
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_vec()
        .map_err(|error| format!("AMD KDS response: {error}"))?;
    if body.is_empty() {
        return Err("AMD KDS response was empty".into());
    }
    Ok(body)
}
