//! Upgrade manifest file.
//!
//! The TOML file is the operator's view. GitHub attests
//! [`zns_canon::upgrade::canonical_encoding`] of those same fields. Both
//! sides call [`authorize`] on that document and its Sigstore bundle before
//! a sealing key is derived. The attestation must come from
//! [`ATTESTATION_REPOSITORY`] workflow [`ATTESTATION_WORKFLOW`].

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::Deserialize;
use zns_canon::upgrade::{self, UpgradeManifest, ZcashmeRelease};

use crate::error::MigrateError;

pub const ATTESTATION_REPOSITORY: &str = "zns-deployment";

pub const ATTESTATION_WORKFLOW: &str = ".github/workflows/release.yml";

const MANIFEST_VERSION: u32 = 1;
const MAX_BYTES: u64 = 64 * 1024;
const MAX_BUNDLE_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_LEN: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    version: u32,
    sequence: u64,
    from_measurement: String,
    to_measurement: String,
    from_guest_policy: u64,
    to_guest_policy: u64,
    seed_fingerprint: String,
    source_capsule_hash: String,
    artifact_hash: String,
    release: String,
}

pub fn load(path: &Path) -> Result<UpgradeManifest, MigrateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(MigrateError::manifest(format!(
                "{} is a symlink",
                path.display()
            )));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(MigrateError::manifest(format!(
                "{} is not a file",
                path.display()
            )));
        }
        Ok(meta) if meta.len() > MAX_BYTES => {
            return Err(MigrateError::manifest(format!(
                "{} is larger than {MAX_BYTES} bytes",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(error) => {
            return Err(MigrateError::io(format!("read {}", path.display()), error));
        }
    }

    let text = fs::read_to_string(path)
        .map_err(|error| MigrateError::io(format!("read {}", path.display()), error))?;
    let file: ManifestFile = toml::from_str(&text)
        .map_err(|error| MigrateError::manifest(format!("{}: {error}", path.display())))?;
    if file.version != MANIFEST_VERSION {
        return Err(MigrateError::manifest(format!(
            "version {} is not supported",
            file.version
        )));
    }
    let release = file.release;
    if release.is_empty()
        || release.len() > MAX_RELEASE_LEN
        || release.chars().any(|c| c.is_control())
    {
        return Err(MigrateError::manifest(
            "release must be one non-empty line of at most 256 bytes",
        ));
    }
    let from_measurement = decode_hex("from_measurement", &file.from_measurement)?;
    let to_measurement = decode_hex("to_measurement", &file.to_measurement)?;
    if from_measurement == [0u8; 48] || to_measurement == [0u8; 48] {
        return Err(MigrateError::manifest("measurement must not be all zeros"));
    }
    if file.from_guest_policy == 0 || file.to_guest_policy == 0 {
        return Err(MigrateError::manifest("guest policy must not be zero"));
    }
    let seed_fingerprint = decode_hex("seed_fingerprint", &file.seed_fingerprint)?;
    let source_capsule_hash = decode_hex("source_capsule_hash", &file.source_capsule_hash)?;
    if seed_fingerprint == [0u8; 32] || source_capsule_hash == [0u8; 32] {
        return Err(MigrateError::manifest(
            "seed fingerprint and source capsule hash must not be all zeros",
        ));
    }
    Ok(UpgradeManifest {
        version: file.version,
        sequence: file.sequence,
        from_measurement,
        to_measurement,
        from_guest_policy: file.from_guest_policy,
        to_guest_policy: file.to_guest_policy,
        seed_fingerprint,
        source_capsule_hash,
        artifact_hash: decode_hex("artifact_hash", &file.artifact_hash)?,
        release,
    })
}

/// Require that `document` is the canonical encoding of `manifest` and that
/// the zns-deployment release workflow attested those bytes.
pub fn authorize(
    manifest: &UpgradeManifest,
    document: &Path,
    bundle: &Path,
) -> Result<(), MigrateError> {
    let document = read_regular(document, MAX_BYTES)?;
    let bundle = read_regular(bundle, MAX_BUNDLE_BYTES)?;
    let release = ZcashmeRelease {
        repository: ATTESTATION_REPOSITORY,
        workflow: ATTESTATION_WORKFLOW,
        bundle: &bundle,
    };
    upgrade::authorize_manifest(manifest, &document, &release)?;
    Ok(())
}

fn read_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>, MigrateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(MigrateError::manifest(format!(
                "{} is a symlink",
                path.display()
            )));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(MigrateError::manifest(format!(
                "{} is not a file",
                path.display()
            )));
        }
        Ok(meta) if meta.len() > max_bytes => {
            return Err(MigrateError::manifest(format!(
                "{} is larger than {max_bytes} bytes",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(error) => {
            return Err(MigrateError::io(format!("read {}", path.display()), error));
        }
    }
    let file = File::open(path)
        .map_err(|error| MigrateError::io(format!("read {}", path.display()), error))?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| MigrateError::io(format!("read {}", path.display()), error))?;
    if bytes.len() as u64 > max_bytes {
        return Err(MigrateError::manifest(format!(
            "{} is larger than {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn decode_hex<const N: usize>(field: &str, text: &str) -> Result<[u8; N], MigrateError> {
    let bytes = hex::decode(text.trim())
        .map_err(|_| MigrateError::manifest(format!("{field} is not hex")))?;
    if bytes.len() != N {
        return Err(MigrateError::manifest(format!(
            "{field} is {} bytes, expected {N}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}
