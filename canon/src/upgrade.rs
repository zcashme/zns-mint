use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use sigstore_trust_root::{SigstoreInstance, TrustedRoot};
use sigstore_verify::types::{Bundle, Sha256Hash, SignatureContent, Statement};
use sigstore_verify::{SubjectAltName, VerificationPolicy, VerificationResult, Verifier};
use thiserror::Error;

pub const UPGRADE_DOMAIN: &[u8] = b"ZNS_UPGRADE_V1";

pub const UPGRADE_VERSION: u32 = 1;

pub const ZCASHME_ORG: &str = "zcashme";

pub const ZCASHME_ORG_ID: u64 = 241_353_095;

const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeManifest {
    pub version: u32,
    pub sequence: u64,
    pub from_measurement: [u8; 48],
    pub to_measurement: [u8; 48],
    pub from_guest_policy: u64,
    pub to_guest_policy: u64,
    pub seed_fingerprint: [u8; 32],
    pub source_capsule_hash: [u8; 32],
    pub artifact_hash: [u8; 32],
    pub release: String,
}

#[derive(Clone, Copy, Debug)]
pub struct ZcashmeRelease<'a> {
    pub repository: &'a str,
    pub workflow: &'a str,
    pub bundle: &'a [u8],
}

pub const DEPLOYMENT_REPOSITORY: &str = "zns-deployment";

pub const DEPLOYMENT_WORKFLOW: &str = ".github/workflows/release.yml";

impl<'a> ZcashmeRelease<'a> {
    pub fn deployment(bundle: &'a [u8]) -> Self {
        Self {
            repository: DEPLOYMENT_REPOSITORY,
            workflow: DEPLOYMENT_WORKFLOW,
            bundle,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpgradeError {
    #[error("repository must be a name inside the zcashme org")]
    Repository,

    #[error("manifest bytes are not the canonical encoding")]
    ManifestBytes,

    #[error("GitHub attestation: {0}")]
    Attestation(String),
}

pub fn canonical_encoding(manifest: &UpgradeManifest) -> Vec<u8> {
    let release = manifest.release.as_bytes();
    let release_len = u32::try_from(release.len()).expect("upgrade release name fits in u32 bytes");
    let mut out = Vec::with_capacity(4 + 8 + 48 + 48 + 8 + 8 + 32 + 32 + 32 + 4 + release.len());
    out.extend_from_slice(&manifest.version.to_le_bytes());
    out.extend_from_slice(&manifest.sequence.to_le_bytes());
    out.extend_from_slice(&manifest.from_measurement);
    out.extend_from_slice(&manifest.to_measurement);
    out.extend_from_slice(&manifest.from_guest_policy.to_le_bytes());
    out.extend_from_slice(&manifest.to_guest_policy.to_le_bytes());
    out.extend_from_slice(&manifest.seed_fingerprint);
    out.extend_from_slice(&manifest.source_capsule_hash);
    out.extend_from_slice(&manifest.artifact_hash);
    out.extend_from_slice(&release_len.to_le_bytes());
    out.extend_from_slice(release);
    out
}

pub fn manifest_hash(manifest: &UpgradeManifest) -> [u8; 32] {
    let body = canonical_encoding(manifest);
    let mut input = Vec::with_capacity(UPGRADE_DOMAIN.len() + body.len());
    input.extend_from_slice(UPGRADE_DOMAIN);
    input.extend_from_slice(&body);
    crate::blake2b::<32>(&input)
}

pub fn verify_zcashme_asset(
    asset: &[u8],
    release: &ZcashmeRelease<'_>,
    tag: &str,
) -> Result<[u8; 32], UpgradeError> {
    let digest = sha256(asset);
    verify_zcashme_digest(&digest, release, tag)?;
    Ok(digest)
}

pub fn verify_zcashme_named_asset(
    asset: &[u8],
    name: &str,
    release: &ZcashmeRelease<'_>,
    tag: &str,
) -> Result<[u8; 32], UpgradeError> {
    let digest = sha256(asset);
    verify_zcashme(&digest, Some(name), release, tag)?;
    Ok(digest)
}

pub fn verify_zcashme_digest(
    sha256: &[u8; 32],
    release: &ZcashmeRelease<'_>,
    tag: &str,
) -> Result<(), UpgradeError> {
    verify_zcashme(sha256, None, release, tag)
}

fn verify_zcashme(
    sha256: &[u8; 32],
    name: Option<&str>,
    release: &ZcashmeRelease<'_>,
    tag: &str,
) -> Result<(), UpgradeError> {
    repository_name(release.repository)?;
    workflow_path(release.workflow)?;
    release_tag(tag)?;
    let verifier = verifier()?;
    let bundles = bundles(release.bundle)?;
    let mut last_error = None;
    for bundle in &bundles {
        match authorize_bundle(verifier, sha256, name, bundle, release, tag) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        UpgradeError::Attestation("bundle contained no attestation".to_string())
    }))
}

pub fn decode(document: &[u8]) -> Result<UpgradeManifest, UpgradeError> {
    let mut rest = document;
    let version = u32::from_le_bytes(take(&mut rest)?);
    if version != UPGRADE_VERSION {
        return Err(UpgradeError::ManifestBytes);
    }
    let sequence = u64::from_le_bytes(take(&mut rest)?);
    let from_measurement = take(&mut rest)?;
    let to_measurement = take(&mut rest)?;
    let from_guest_policy = u64::from_le_bytes(take(&mut rest)?);
    let to_guest_policy = u64::from_le_bytes(take(&mut rest)?);
    let seed_fingerprint = take(&mut rest)?;
    let source_capsule_hash = take(&mut rest)?;
    let artifact_hash = take(&mut rest)?;
    let release_len = u32::from_le_bytes(take(&mut rest)?);
    if usize::try_from(release_len).ok() != Some(rest.len()) {
        return Err(UpgradeError::ManifestBytes);
    }
    let release = std::str::from_utf8(rest)
        .map_err(|_| UpgradeError::ManifestBytes)?
        .to_owned();
    Ok(UpgradeManifest {
        version,
        sequence,
        from_measurement,
        to_measurement,
        from_guest_policy,
        to_guest_policy,
        seed_fingerprint,
        source_capsule_hash,
        artifact_hash,
        release,
    })
}

fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], UpgradeError> {
    let (head, tail) = rest
        .split_first_chunk::<N>()
        .ok_or(UpgradeError::ManifestBytes)?;
    *rest = tail;
    Ok(*head)
}

pub fn authorize_document(
    document: &[u8],
    release: &ZcashmeRelease<'_>,
) -> Result<UpgradeManifest, UpgradeError> {
    let manifest = decode(document)?;
    if canonical_encoding(&manifest) != document {
        return Err(UpgradeError::ManifestBytes);
    }
    verify_zcashme_asset(document, release, &manifest.release)?;
    Ok(manifest)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn repository_name(name: &str) -> Result<(), UpgradeError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(char::is_whitespace)
    {
        return Err(UpgradeError::Repository);
    }
    Ok(())
}

fn workflow_path(workflow: &str) -> Result<(), UpgradeError> {
    let bad = workflow.is_empty()
        || workflow.starts_with('/')
        || workflow.contains('@')
        || workflow.contains('\\')
        || workflow.contains(char::is_whitespace)
        || workflow
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..");
    if bad {
        return Err(UpgradeError::Attestation(
            "workflow path is empty or not a relative path".into(),
        ));
    }
    Ok(())
}

fn bundles(bytes: &[u8]) -> Result<Vec<Bundle>, UpgradeError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| UpgradeError::Attestation("bundle is not utf-8".into()))?;
    if let Ok(bundle) = Bundle::from_json(text) {
        return Ok(vec![bundle]);
    }
    let mut parsed = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        parsed.push(Bundle::from_json(line).map_err(attest)?);
    }
    if parsed.is_empty() {
        return Err(UpgradeError::Attestation(
            "bundle contained no attestation".into(),
        ));
    }
    Ok(parsed)
}

fn verifier() -> Result<&'static Verifier, UpgradeError> {
    static SLOT: OnceLock<Result<Verifier, String>> = OnceLock::new();
    let stored = SLOT.get_or_init(|| {
        let root = TrustedRoot::from_embedded(SigstoreInstance::PublicGood)
            .map_err(|err| err.to_string())?;
        Verifier::new(&root).map_err(|err| err.to_string())
    });
    match stored {
        Ok(verifier) => Ok(verifier),
        Err(err) => Err(UpgradeError::Attestation(err.clone())),
    }
}

fn policy() -> VerificationPolicy {
    VerificationPolicy::any_identity().require_issuer(GITHUB_ACTIONS_ISSUER)
}

fn release_tag(tag: &str) -> Result<(), UpgradeError> {
    let Some(rest) = tag.strip_prefix('v') else {
        return Err(UpgradeError::Attestation(
            "release must be a v* tag, not a git ref".into(),
        ));
    };
    let plain = !rest.is_empty()
        && !rest.contains("..")
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-');
    if plain {
        return Ok(());
    }
    Err(UpgradeError::Attestation(
        "release must be a v* tag, not a git ref".into(),
    ))
}

fn workflow_identity(repository: &str, workflow: &str, tag: &str) -> String {
    format!("https://github.com/{ZCASHME_ORG}/{repository}/{workflow}@refs/tags/{tag}")
}

fn authorize_bundle(
    verifier: &Verifier,
    sha256: &[u8; 32],
    name: Option<&str>,
    bundle: &Bundle,
    release: &ZcashmeRelease<'_>,
    tag: &str,
) -> Result<(), UpgradeError> {
    let result = verifier
        .verify(Sha256Hash::new(*sha256), bundle, &policy())
        .map_err(attest)?;
    require_checked(&result)?;
    let statement = require_slsa(bundle)?;
    if let Some(name) = name {
        require_subject(&statement, sha256, name)?;
    }
    require_zcashme(&result, release.repository, release.workflow, tag)
}

fn require_subject(
    statement: &Statement,
    sha256: &[u8; 32],
    name: &str,
) -> Result<(), UpgradeError> {
    let digest = Sha256Hash::new(*sha256);
    if statement
        .subject
        .iter()
        .any(|subject| subject.name == name && subject.digest.sha256 == Some(digest))
    {
        return Ok(());
    }
    Err(UpgradeError::Attestation(format!(
        "no attested subject named {name} has this digest"
    )))
}

fn require_checked(result: &VerificationResult) -> Result<(), UpgradeError> {
    if result.certificate_verified()
        && result.sct_verified()
        && result.tlog_verified()
        && result.identity_policy_checked()
        && result.issuer() == Some(GITHUB_ACTIONS_ISSUER)
    {
        return Ok(());
    }
    Err(UpgradeError::Attestation(
        "attestation was not checked against the certificate and the transparency log".into(),
    ))
}

fn require_slsa(bundle: &Bundle) -> Result<Statement, UpgradeError> {
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return Err(UpgradeError::Attestation(
            "bundle is not a SLSA provenance statement".into(),
        ));
    };
    let statement: Statement =
        serde_json::from_slice(envelope.payload.as_bytes()).map_err(attest)?;
    if statement.type_ == IN_TOTO_STATEMENT_V1 && statement.predicate_type == SLSA_PROVENANCE_V1 {
        return Ok(statement);
    }
    Err(UpgradeError::Attestation(format!(
        "expected SLSA provenance {SLSA_PROVENANCE_V1}, found {}",
        statement.predicate_type
    )))
}

fn require_zcashme(
    result: &VerificationResult,
    repository: &str,
    workflow: &str,
    tag: &str,
) -> Result<(), UpgradeError> {
    let claims = result
        .certificate()
        .map(|cert| &cert.ci_claims)
        .ok_or_else(|| {
            UpgradeError::Attestation("attestation has no signing certificate".into())
        })?;
    let found = source_repository(claims);
    let expected = format!("{ZCASHME_ORG}/{repository}");
    if found != expected {
        return Err(UpgradeError::Attestation(format!(
            "source repository mismatch: expected {expected}, found {found}"
        )));
    }
    let owner_id = ZCASHME_ORG_ID.to_string();
    if claims.source_repository_owner_identifier.as_deref() != Some(owner_id.as_str()) {
        return Err(UpgradeError::Attestation(format!(
            "source repository owner id mismatch: expected {owner_id}"
        )));
    }
    let expected_san = workflow_identity(repository, workflow, tag);
    let san = result.identity().map(SubjectAltName::as_str).unwrap_or("");
    if san != expected_san {
        return Err(UpgradeError::Attestation(format!(
            "workflow identity mismatch: expected {expected_san}, found {san}"
        )));
    }
    if claims
        .build_signer_uri
        .as_deref()
        .is_some_and(|uri| uri != san)
    {
        return Err(UpgradeError::Attestation(
            "build signer uri does not match the certificate identity".into(),
        ));
    }
    Ok(())
}

fn source_repository(claims: &sigstore_verify::crypto::FulcioCiClaims) -> String {
    let from_uri = claims.source_repository_uri.as_deref().map(|uri| {
        uri.strip_prefix("https://github.com/")
            .unwrap_or(uri)
            .to_string()
    });
    let from_deprecated = claims
        .deprecated_github
        .workflow_repository
        .as_deref()
        .map(str::to_string);
    match (from_uri, from_deprecated) {
        (Some(uri), Some(old)) if uri != old => format!("{uri} (also {old})"),
        (Some(uri), _) => uri,
        (None, Some(old)) => old,
        (None, None) => "absent".to_string(),
    }
}

fn attest(err: impl ToString) -> UpgradeError {
    UpgradeError::Attestation(err.to_string())
}
