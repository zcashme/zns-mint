//! SEV-SNP attestation: request, parse, and self-verify.
//!
//! This module isolates all interaction with the AMD PSP (Platform Security
//! Processor) into one place so that the genesis ceremony stays a linear
//! script and the attestation logic is independently testable and auditable.
//!
//! Flow:
//!   1. `capsule::hash()` — BLAKE2b-256 of the capsule's on-disk bytes.
//!   2. `request()` — compute the 64-byte `report_data` that binds the
//!      attestation to this specific capsule (BLAKE2b-512 of
//!      fingerprint ‖ capsule hash), then call the PSP via `/dev/sev-guest`
//!      for a normal SNP report. That report is the VCEK-signed evidence.
//!   3. Fetch the public VCEK and ASK from AMD's Key Distribution Service.
//!      The ARK in that response is not the trust anchor.
//!   4. `verify_vcek_report()` — require the ASK to chain to a pinned AMD
//!      ARK, and the VCEK signature to cover the report.
//!      `Attestation::verify_report_data()` then checks `report_data` and
//!      that the measurement is not zero. Both run before the attestation
//!      report is written to disk. `verify()` and `stored()` check the
//!      signature again before a report already on disk is used, and return
//!      an error instead of panicking. The VCEK and the product cert chain
//!      are saved under `/state/kds` after they pass those checks. A later
//!      report for the same chip and reported TCB reuses them and does not
//!      call AMD KDS.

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

/// Length of the SEV-SNP `report_data` field, and of the BLAKE2b-512 digest
/// this module writes there.
pub const REPORT_DATA_LEN: usize = 64;

/// A stored attestation report failed verification.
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

/// This guest launches at `0x30000`: SMT is allowed, and debug and a migration
/// agent are not. The host cannot read guest memory. A capsule sealed under
/// this policy does not open under another one.
pub const LAUNCH_POLICY: u64 = 0x30000;

/// Minimum `reported_tcb.snp` from AMD-SB-3034 ("TCB Value for SEV Attestation").
/// Siena uses the Genoa value. The bulletin does not publish a floor for the
/// other TCB components.
fn min_reported_snp(product: &str) -> Result<u8, String> {
    match product {
        "Milan" => Ok(0x1D),
        "Genoa" => Ok(0x1C),
        "Turin" => Ok(0x05),
        other => Err(format!("no SNP TCB floor for {other}")),
    }
}

/// Parsed attestation report with the fields zns-keygen needs.
///
/// `report_bytes` is the raw 1184-byte report exactly as the PSP signed it.
/// The other fields are extracted from the parsed report for convenience
/// and for the custody manifest.
pub struct Attestation {
    /// Raw attestation report bytes (signed by the PSP, written to disk as-is).
    pub report_bytes: Vec<u8>,
    /// VM launch measurement. Commits to the measured guest launch state
    /// (48 bytes, hex in manifest). It is not itself a hash of the `zns-keygen` binary.
    pub measurement: [u8; 48],
    /// Guest policy value (u64, hex in manifest).
    pub guest_policy: u64,
    /// Platform TCB at report time (components formatted for the manifest).
    pub tcb_version: String,
    /// The report_data we supplied (kept for the sanity check).
    ///
    /// Unused on non-Linux, where `request` refuses to run.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub report_data: [u8; REPORT_DATA_LEN],
}

impl Attestation {
    /// Check that the report embeds the `report_data` we requested and that
    /// the launch measurement is not all zeros.
    ///
    /// This is not the AMD signature check. Call `verify_vcek_report` for that.
    ///
    /// Called only on Linux, where a real PSP report is available.
    /// [`request`] still treats a failure here as fatal. [`stored`] returns it.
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

/// The capsule attestation layout:
/// `report_data = BLAKE2b-512(seed_fingerprint ‖ BLAKE2b-256(capsule_bytes))`.
/// Binding the report to this pair is what stops one ceremony's attestation
/// being reused for a different capsule.
fn report_data(fingerprint: &SeedFingerprint, capsule_hash: &[u8; 32]) -> [u8; REPORT_DATA_LEN] {
    let mut input = Vec::with_capacity(FINGERPRINT_LEN + 32);
    input.extend_from_slice(&fingerprint.to_bytes());
    input.extend_from_slice(capsule_hash);

    crate::blake2b(&input)
}

/// Request a SEV-SNP attestation binding this capsule to this seed
/// fingerprint. Callers pass the capsule's on-disk bytes; the report layout
/// is computed here.
pub fn request(capsule_bytes: &[u8], expected_fingerprint: &SeedFingerprint) -> Attestation {
    request_report_data(&report_data(
        expected_fingerprint,
        &crate::capsule::hash(capsule_bytes),
    ))
}

/// Ask the PSP for a report and verify it end-to-end: launch policy, reported
/// SNP TCB, VCEK signature, pinned ARK chain, requested `report_data`,
/// non-zero measurement.
fn request_report_data(requested_report_data: &[u8; REPORT_DATA_LEN]) -> Attestation {
    #[cfg(not(target_os = "linux"))]
    {
        // No counterfeit attestations: off the enclave there is no
        // attestation, dev mode included.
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

/// Verify a stored report against the capsule it claims to attest: the
/// report must embed the capsule layout's `report_data`, carry a valid VCEK
/// signature, and chain to a pinned AMD ARK. Delegates to [`stored`].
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

/// Verify a stored report whose expected `report_data` the caller composed.
///
/// Capsule attestations should use [`verify`], which derives the expected
/// `report_data` itself. This is the general form for callers whose report
/// layout is their own (migration hand-off flows).
///
/// The VCEK and the product cert chain are cached under `/state/kds` after
/// they pass the signature checks. The report is still checked on every call.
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

/// Verify that `report` was signed by `vcek`, and that `ask` chains to a pinned AMD ARK.
///
/// `ask` and `vcek` are public certificates obtained from AMD KDS. The ARK
/// served beside the ASK is not trusted by itself: the ASK must verify under
/// the Milan, Genoa, or Turin ARK built into the `sev` crate.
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

/// Refuse a debug launch and firmware below the pinned SNP TCB.
///
/// Called from [`request`] and [`stored`] after the report parses and before
/// AMD is contacted. Signature verification follows when these admission checks succeed.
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
    // `Chain::verify` checks ARK -> ASK -> VCEK; either link can be the one
    // that failed under every root.
    Err(
        "no pinned AMD ARK (Milan, Genoa, or Turin) verifies the chain: the ASK is not \
         signed by it, or the VCEK is not signed by the ASK"
            .into(),
    )
}

const KDS_ORIGIN: &str = "https://kdsintf.amd.com/vcek/v1";

/// Guest state disk. Mint, keygen, and migrate all verify through `stored`
/// and would otherwise download the same VCEK until AMD answers 429.
const KDS_CACHE_DIR: &str = "/state/kds";

/// AMD KDS product name for the CPUID family and model in an SNP report.
///
/// Siena and Bergamo use the Genoa key hierarchy. Venice has no pinned ARK here.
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

/// VCEK URL for the reported TCB. That is the TCB the VCEK was derived from.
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

/// Load a cached VCEK and cert chain, or download them.
///
/// A hit still runs `ask_from_kds_chain` and `verify_vcek_report` against this
/// report. Saved bytes that fail those checks are ignored and downloaded.
/// Files are written only after the checks succeed. A missing directory or a
/// failed write leaves a successful verification in place.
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

/// VCEK file name: product, chip id, and the reported TCB fields in `vcek_url`.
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

/// Create `/state/kds` if needed. A failure here does not undo a verification
/// that already holds good certificates.
///
/// Each file is written to a temporary name in the same directory, flushed,
/// and renamed over the destination. A crash or a concurrent reader never
/// sees a truncated VCEK or cert chain.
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

/// The cert-chain bundle holds the ASK and the KDS ARK. Return the ASK that
/// chains to a pinned ARK and signs this VCEK.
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
