use zns_canon::attestation::LAUNCH_POLICY;
use zns_canon::capsule;
use zns_canon::id_key::{id_block, IdKey};
use zns_canon::sealing::{derive_sealing_key, SealedTo};
use zns_canon::upgrade::{verify_zcashme_named_asset, ZcashmeRelease};

use crate::cli::SignArgs;
use crate::error::MigrateError;
use crate::manifest::{read_regular, MAX_BUNDLE_BYTES};
use crate::persist;

#[cfg(feature = "testnet")]
const NETWORK: &str = "testnet";
#[cfg(not(feature = "testnet"))]
const NETWORK: &str = "mainnet";

const MEASUREMENT_HEX_LEN: usize = 96;

pub fn run(args: &SignArgs) -> Result<(), MigrateError> {
    let id_block_path = args.out_dir.join("id-block.bin");
    let id_auth_path = args.out_dir.join("id-auth.bin");
    persist::guard_output(&id_block_path)?;
    persist::guard_output(&id_auth_path)?;

    let text = read_regular(&args.measurement, MEASUREMENT_HEX_LEN as u64 + 1)?;
    let measurement = parse_measurement(&text)?;
    let bundle = read_regular(&args.attestation_bundle, MAX_BUNDLE_BYTES)?;
    let name = format!("zns-{NETWORK}-snp-measurement.txt");
    verify_zcashme_named_asset(
        &text,
        &name,
        &ZcashmeRelease::deployment(&bundle),
        &args.tag,
    )?;

    let sealing_key = derive_sealing_key(SealedTo::for_this_launch()?)?;
    let capsule_bytes = capsule::read_capsule_file(&args.input_capsule)?;
    let capsule = capsule::parse_capsule(&capsule_bytes)?;
    let block = id_block(&measurement, LAUNCH_POLICY);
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

fn parse_measurement(text: &[u8]) -> Result<[u8; 48], MigrateError> {
    let digits = text
        .strip_suffix(b"\n")
        .filter(|digits| digits.len() == MEASUREMENT_HEX_LEN)
        .filter(|digits| {
            digits
                .iter()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or_else(|| {
            MigrateError::Sign("measurement must be 96 lowercase hex digits and a newline".into())
        })?;
    let mut measurement = [0u8; 48];
    hex::decode_to_slice(digits, &mut measurement)
        .map_err(|e| MigrateError::Sign(format!("measurement: {e}")))?;
    if measurement == [0u8; 48] {
        return Err(MigrateError::Sign(
            "measurement must not be all zeros".into(),
        ));
    }
    Ok(measurement)
}
