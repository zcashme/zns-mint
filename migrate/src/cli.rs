use std::path::PathBuf;
use std::time::Duration;

use crate::error::MigrateError;

pub const USAGE: &str = "\
zns-migrate — move a sealed ZNS seed to the next measured guest, or sign a
release's ID block with the seed's ID key

USAGE:
    zns-migrate source --upgrade-document <BYTES> \\
                       --attestation-bundle <BUNDLE> --transport-dir <DIR> \\
                       --input-capsule <PATH> --timeout-secs <N>
    zns-migrate target --upgrade-document <BYTES> \\
                       --attestation-bundle <BUNDLE> --transport-dir <DIR> \\
                       --output-capsule <PATH> --timeout-secs <N>
    zns-migrate sign --input-capsule <PATH> --measurement <FILE> \\
                     --attestation-bundle <BUNDLE> --tag <vX.Y.Z> --out-dir <DIR>

Sign reads one release's zns-<network>-snp-measurement.txt, requires the
zns-deployment release workflow to have attested it under that name for that
tag, unseals the capsule with the key of its own launch, and writes
id-block.bin and id-auth.bin, the ID block for that measurement and guest
policy 0x30000 signed with the seed's ID key. It will not overwrite them.

Source and target may start in either order. Target waits until source marks
the transport directory, then publishes an attested offer before source
unseals anything. The directory is an untrusted one-shot channel:

    source.ready
    offer.bin
    attestation.bin
    encrypted_seed.bin
    source_attestation.bin
    zns_custody_manifest.toml
    receipt.bin
    receipt_attestation.bin

Source copies the custody manifest in the open from the input capsule's
directory and publishes it beside the ciphertext; it is the only ceremony
file on the channel. The seed stays sealed.
Use a fresh directory for each attempt. The capsule stays outside it.
Target will not overwrite an existing capsule.

--timeout-secs <N> is how long to wait for the peer, at most 86400.

The upgrade document and the Sigstore bundle stay outside the transport
directory. Every upgrade field is read from the attested document bytes. Both
sides require the zns-deployment release workflow to have attested that
document before a sealing key is derived. Source requires the target report's
measurement to equal to_measurement and its guest policy to equal
to_guest_policy. It also requires its own report to match from_measurement and
from_guest_policy, and the input capsule's file hash and fingerprint to match
the document, before it unseals. Target requires the source report's
measurement to equal from_measurement and its guest policy to equal
from_guest_policy, and that report must bind the offer, the ciphertext, and
the custody manifest, before it installs a capsule.
Source accepts the receipt only when receipt_attestation.bin binds that offer
and that receipt, and the report measurement equals to_measurement and its
guest policy equals to_guest_policy.
";

const MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Source,
    Target,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub role: Role,
    pub upgrade_document: PathBuf,
    pub attestation_bundle: PathBuf,
    pub transport_dir: PathBuf,
    pub input_capsule: Option<PathBuf>,
    pub output_capsule: Option<PathBuf>,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignArgs {
    pub input_capsule: PathBuf,
    pub measurement: PathBuf,
    pub attestation_bundle: PathBuf,
    pub tag: String,
    pub out_dir: PathBuf,
}

#[derive(Debug)]
pub enum Command {
    Help,
    Run(Args),
    Sign(SignArgs),
}

pub fn parse<I, S>(args: I) -> Result<Command, MigrateError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = args.into_iter().map(|arg| arg.as_ref().to_string());
    let _program = args.next();
    let role = match args.next().as_deref() {
        None => return Err(MigrateError::usage("missing role: source, target or sign")),
        Some("-h" | "--help") => return Ok(Command::Help),
        Some("source") => Role::Source,
        Some("target") => Role::Target,
        Some("sign") => return parse_sign(args),
        Some(other) => {
            return Err(MigrateError::usage(format!(
                "unknown role {other}; expected source, target or sign"
            )));
        }
    };

    let mut upgrade_document = None;
    let mut attestation_bundle = None;
    let mut transport_dir = None;
    let mut input_capsule = None;
    let mut output_capsule = None;
    let mut timeout = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--upgrade-document" => set_once(
                &mut upgrade_document,
                "--upgrade-document",
                value("--upgrade-document", &mut args)?,
            )?,
            "--attestation-bundle" => set_once(
                &mut attestation_bundle,
                "--attestation-bundle",
                value("--attestation-bundle", &mut args)?,
            )?,
            "--transport-dir" => set_once(
                &mut transport_dir,
                "--transport-dir",
                value("--transport-dir", &mut args)?,
            )?,
            "--input-capsule" => set_once(
                &mut input_capsule,
                "--input-capsule",
                value("--input-capsule", &mut args)?,
            )?,
            "--output-capsule" => set_once(
                &mut output_capsule,
                "--output-capsule",
                value("--output-capsule", &mut args)?,
            )?,
            "--timeout-secs" => {
                let text = value("--timeout-secs", &mut args)?;
                let secs: u64 = text.parse().map_err(|_| {
                    MigrateError::usage(format!("--timeout-secs {text} is not an integer"))
                })?;
                if secs == 0 || secs > MAX_TIMEOUT_SECS {
                    return Err(MigrateError::usage(format!(
                        "--timeout-secs must be 1..={MAX_TIMEOUT_SECS}"
                    )));
                }
                timeout = Some(Duration::from_secs(secs));
            }
            other => {
                return Err(MigrateError::usage(format!("unknown argument {other}")));
            }
        }
    }

    let upgrade_document =
        upgrade_document.ok_or_else(|| MigrateError::usage("--upgrade-document is required"))?;
    let attestation_bundle = attestation_bundle
        .ok_or_else(|| MigrateError::usage("--attestation-bundle is required"))?;
    let transport_dir =
        transport_dir.ok_or_else(|| MigrateError::usage("--transport-dir is required"))?;
    let timeout = timeout.ok_or_else(|| MigrateError::usage("--timeout-secs is required"))?;

    match role {
        Role::Source => {
            if output_capsule.is_some() {
                return Err(MigrateError::usage("source does not take --output-capsule"));
            }
            if input_capsule.is_none() {
                return Err(MigrateError::usage("--input-capsule is required"));
            }
        }
        Role::Target => {
            if input_capsule.is_some() {
                return Err(MigrateError::usage("target does not take --input-capsule"));
            }
            if output_capsule.is_none() {
                return Err(MigrateError::usage("--output-capsule is required"));
            }
        }
    }

    Ok(Command::Run(Args {
        role,
        upgrade_document: PathBuf::from(upgrade_document),
        attestation_bundle: PathBuf::from(attestation_bundle),
        transport_dir: PathBuf::from(transport_dir),
        input_capsule: input_capsule.map(PathBuf::from),
        output_capsule: output_capsule.map(PathBuf::from),
        timeout,
    }))
}

fn parse_sign(mut args: impl Iterator<Item = String>) -> Result<Command, MigrateError> {
    let mut input_capsule = None;
    let mut measurement = None;
    let mut attestation_bundle = None;
    let mut tag = None;
    let mut out_dir = None;
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--input-capsule" => &mut input_capsule,
            "--measurement" => &mut measurement,
            "--attestation-bundle" => &mut attestation_bundle,
            "--tag" => &mut tag,
            "--out-dir" => &mut out_dir,
            other => {
                return Err(MigrateError::usage(format!(
                    "unknown argument {other} for sign"
                )));
            }
        };
        set_once(slot, &arg, value(&arg, &mut args)?)?;
    }
    let required = |slot: Option<String>, flag: &str| {
        slot.ok_or_else(|| MigrateError::usage(format!("{flag} is required")))
    };
    Ok(Command::Sign(SignArgs {
        input_capsule: PathBuf::from(required(input_capsule, "--input-capsule")?),
        measurement: PathBuf::from(required(measurement, "--measurement")?),
        attestation_bundle: PathBuf::from(required(attestation_bundle, "--attestation-bundle")?),
        tag: required(tag, "--tag")?,
        out_dir: PathBuf::from(required(out_dir, "--out-dir")?),
    }))
}

fn set_once(slot: &mut Option<String>, flag: &str, value: String) -> Result<(), MigrateError> {
    if slot.is_some() {
        return Err(MigrateError::usage(format!("{flag} was given twice")));
    }
    *slot = Some(value);
    Ok(())
}

fn value(flag: &str, args: &mut impl Iterator<Item = String>) -> Result<String, MigrateError> {
    let Some(value) = args.next() else {
        return Err(MigrateError::usage(format!("{flag} needs a value")));
    };
    if value.starts_with('-') || value.is_empty() {
        return Err(MigrateError::usage(format!(
            "{flag} needs a value, got {value}"
        )));
    }
    Ok(value)
}
