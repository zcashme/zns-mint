use zns_canon::capsule;
use zns_canon::id_key::{id_block, IdKey};
use zns_canon::sealing::{derive_sealing_key, get_attestation, SealedTo};
use zns_canon::upgrade;

use crate::attest::{self, require_measurement, require_policy};
use crate::cli::SignArgs;
use crate::error::MigrateError;
use crate::manifest;
use crate::persist;
use crate::source::require_source_capsule;

pub fn run(args: &SignArgs) -> Result<(), MigrateError> {
    let id_block_path = args.out_dir.join("id-block.bin");
    let id_auth_path = args.out_dir.join("id-auth.bin");
    persist::guard_output(&id_block_path)?;
    persist::guard_output(&id_auth_path)?;

    let manifest = manifest::authorize(&args.upgrade_document, &args.attestation_bundle)?;
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&upgrade::manifest_hash(&manifest));
    let report = get_attestation(&report_data)?;
    if report.as_bytes().is_empty() {
        return Err(MigrateError::transport("TEE returned an empty attestation"));
    }
    let own = attest::verified_report(report.as_bytes(), &report_data)?;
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

    let capsule_bytes = capsule::read_capsule_file(&args.input_capsule)?;
    let capsule = capsule::parse_capsule(&capsule_bytes)?;
    require_source_capsule(&manifest, &capsule_bytes, &capsule.fingerprint)?;

    let sealing_key = derive_sealing_key(SealedTo::for_this_launch()?)?;
    let block = id_block(&manifest.to_measurement, manifest.to_guest_policy);
    let auth = {
        let seed = capsule::unseal_seed(&sealing_key, &capsule)?;
        IdKey::from_seed(&seed).sign(&block)
    };

    persist::commit_files(vec![
        (
            persist::stage_file(&id_block_path, &block, 0o644)?,
            id_block_path,
        ),
        (
            persist::stage_file(&id_auth_path, &auth, 0o644)?,
            id_auth_path,
        ),
    ])
}
