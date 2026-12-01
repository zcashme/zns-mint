//! M1. One pass, then exit.
//!
//! ```text
//! verify manifest structure (already done by the loader)
//! verify M2 attestation
//! verify target measurement and guest policy
//! verify our measurement and guest policy are the source's
//! verify the capsule file and fingerprint are the named seed
//! unseal
//! encrypt
//! attest the transfer
//! publish the transfer only if that report matches the source measurement and policy
//! zeroize seed
//! wait for the receipt and the target's attestation of it
//! exit only when that report matches the target measurement and policy
//! ```
//!
//! There is no second offer: any failed check returns before the seed is
//! unsealed.

use rand::rngs::SysRng;
use tracing::info;
use zns_canon::capsule;
use zns_canon::custody;
use zns_canon::migration::{self, MigrationOffer};
use zns_canon::sealing::{get_attestation, SealingKey};
use zns_canon::upgrade::{self, UpgradeManifest};

use crate::attest::{self, require_measurement, require_policy};
use crate::cli::Args;
use crate::error::MigrateError;
use crate::handoff;
use crate::transport::{self, DirTransport};

pub fn run(
    sealing_key: &SealingKey,
    args: &Args,
    manifest: &UpgradeManifest,
    transport: &DirTransport,
) -> Result<(), MigrateError> {
    let input = args
        .input_capsule
        .as_deref()
        .ok_or_else(|| MigrateError::usage("--input-capsule is required"))?;
    transport::require_regular_file(input)?;
    transport::capsule_outside_transport(input, transport.dir())?;

    info!(
        manifest = hex::encode(upgrade::manifest_hash(manifest)),
        "source watching"
    );
    transport.source_begin()?;

    let offer = handoff::decode_offer(&transport.wait_offer()?)?;
    let report = transport.wait_attestation()?;
    let expected = migration::migration_report_data(&offer);
    let target = attest::verified_report(&report, &expected)?;
    authorize(manifest, &offer, &target.measurement, target.guest_policy)?;
    info!(
        measurement = hex::encode(target.measurement),
        "target measurement authorized"
    );

    let source_identity = handoff::source_report_data(&offer);
    let source_identity_report = get_attestation(&source_identity)?;
    if source_identity_report.as_bytes().is_empty() {
        return Err(MigrateError::transport("TEE returned an empty attestation"));
    }
    let own = attest::verified_report(source_identity_report.as_bytes(), &source_identity)?;
    require_measurement(
        &own.measurement,
        &manifest.from_measurement,
        MigrateError::SourceMeasurement,
    )?;
    require_policy(
        own.guest_policy,
        manifest.from_guest_policy,
        MigrateError::SourceGuestPolicy,
    )?;

    let capsule_bytes = capsule::read_capsule_file(input)?;
    let capsule = capsule::parse_capsule(&capsule_bytes)?;
    require_source_capsule(manifest, &capsule_bytes, &capsule.fingerprint)?;
    let custody_manifest = read_custody_manifest(input)?;
    let transfer = {
        let seed = capsule::unseal_seed(sealing_key, &capsule)?;
        let transfer = migration::encrypt_seed(&seed, &offer, &mut SysRng)?;
        drop(seed);
        transfer
    };
    let transfer_report = handoff::transfer_report_data(&offer, &transfer, &custody_manifest);
    let source_report = get_attestation(&transfer_report)?;
    if source_report.as_bytes().is_empty() {
        return Err(MigrateError::transport("TEE returned an empty attestation"));
    }
    let source = attest::verified_report(source_report.as_bytes(), &transfer_report)?;
    require_measurement(
        &source.measurement,
        &manifest.from_measurement,
        MigrateError::SourceMeasurement,
    )?;
    require_policy(
        source.guest_policy,
        manifest.from_guest_policy,
        MigrateError::SourceGuestPolicy,
    )?;
    transport.publish_encrypted_seed(&handoff::encode_transfer(&transfer))?;
    transport.publish_source_attestation(source_report.as_bytes())?;
    transport.publish_ceremony(custody::FILE, &custody_manifest)?;
    info!("seed wrapped; plaintext dropped");

    let receipt = wait_peer(transport.wait_receipt())?;
    let receipt = handoff::decode_receipt(&receipt)?;
    handoff::verify_receipt(&receipt, manifest, &capsule_bytes, &capsule.fingerprint)?;
    let receipt_report = wait_peer(transport.wait_receipt_attestation())?;
    let expected = handoff::receipt_report_data(&offer, &receipt);
    let receipt_report = attest::verified_report(&receipt_report, &expected)?;
    require_measurement(
        &receipt_report.measurement,
        &manifest.to_measurement,
        MigrateError::Measurement,
    )?;
    require_policy(
        receipt_report.guest_policy,
        manifest.to_guest_policy,
        MigrateError::GuestPolicy,
    )?;
    info!(
        capsule = hex::encode(receipt.new_capsule_hash),
        fingerprint = hex::encode(receipt.seed_fingerprint),
        "receipt accepted"
    );
    Ok(())
}

pub(crate) fn authorize(
    manifest: &UpgradeManifest,
    offer: &MigrationOffer,
    measurement: &[u8; 48],
    guest_policy: u64,
) -> Result<(), MigrateError> {
    require_measurement(
        measurement,
        &manifest.to_measurement,
        MigrateError::Measurement,
    )?;
    require_policy(
        guest_policy,
        manifest.to_guest_policy,
        MigrateError::GuestPolicy,
    )?;
    if offer.manifest_hash != upgrade::manifest_hash(manifest) {
        return Err(MigrateError::ManifestHash);
    }
    Ok(())
}

pub(crate) fn require_source_capsule(
    manifest: &UpgradeManifest,
    capsule_bytes: &[u8],
    fingerprint: &[u8; 32],
) -> Result<(), MigrateError> {
    if fingerprint != &manifest.seed_fingerprint {
        return Err(MigrateError::SeedFingerprint);
    }
    if handoff::hash_capsule(capsule_bytes) != manifest.source_capsule_hash {
        return Err(MigrateError::SourceCapsule);
    }
    Ok(())
}

/// The custody manifest beside the capsule: the mint's only ceremony input.
fn read_custody_manifest(capsule: &std::path::Path) -> Result<Vec<u8>, MigrateError> {
    let path = crate::persist::containing_dir(capsule).join(custody::FILE);
    transport::read_regular(&path, transport::CEREMONY_MAX)
}

fn wait_peer(result: Result<Vec<u8>, MigrateError>) -> Result<Vec<u8>, MigrateError> {
    match result {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.to_string().contains("timed out") => Err(MigrateError::transport(
            format!("{error}; encrypted seed was already written, not retrying"),
        )),
        Err(error) => Err(error),
    }
}
