//! Upgrade document.
//!
//! The `zns-deployment` release workflow attests
//! [`zns_canon::upgrade::canonical_encoding`] of the upgrade's fields. Both
//! sides read those fields from the signed bytes with [`authorize`] before a
//! sealing key is derived. The attestation must come from
//! [`ZcashmeRelease::deployment`]. The readable `upgrade.toml` in a release is
//! for people; it is not read here.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use zns_canon::upgrade::{self, UpgradeManifest, ZcashmeRelease};

use crate::error::MigrateError;

const MAX_BYTES: u64 = 64 * 1024;
const MAX_BUNDLE_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_LEN: usize = 256;

/// Read the upgrade document and its bundle, require that the
/// `zns-deployment` release workflow attested the document, and return the
/// upgrade it holds.
pub fn authorize(document: &Path, bundle: &Path) -> Result<UpgradeManifest, MigrateError> {
    let document = read_regular(document, MAX_BYTES)?;
    let bundle = read_regular(bundle, MAX_BUNDLE_BYTES)?;
    let manifest = upgrade::authorize_document(&document, &ZcashmeRelease::deployment(&bundle))?;
    check(&manifest)?;
    Ok(manifest)
}

fn check(manifest: &UpgradeManifest) -> Result<(), MigrateError> {
    let release = &manifest.release;
    if release.is_empty()
        || release.len() > MAX_RELEASE_LEN
        || release.chars().any(|c| c.is_control())
    {
        return Err(MigrateError::manifest(
            "release must be one non-empty line of at most 256 bytes",
        ));
    }
    if manifest.from_measurement == [0u8; 48] || manifest.to_measurement == [0u8; 48] {
        return Err(MigrateError::manifest("measurement must not be all zeros"));
    }
    if manifest.from_guest_policy == 0 || manifest.to_guest_policy == 0 {
        return Err(MigrateError::manifest("guest policy must not be zero"));
    }
    if manifest.seed_fingerprint == [0u8; 32] || manifest.source_capsule_hash == [0u8; 32] {
        return Err(MigrateError::manifest(
            "seed fingerprint and source capsule hash must not be all zeros",
        ));
    }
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
