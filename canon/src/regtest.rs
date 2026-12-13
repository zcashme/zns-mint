use secrecy::Secret;
use std::path::Path;
use zip32::fingerprint::SeedFingerprint;

use crate::capsule;
use crate::sealing::dev_sealing_key;

pub const DEV_SEED: [u8; 32] = [0u8; 32];

pub fn dev_seed_fingerprint() -> SeedFingerprint {
    SeedFingerprint::from_seed(&DEV_SEED).expect("32 bytes is a valid seed")
}

pub fn write_dev_keys(
    dir: impl AsRef<Path>,
    birthday: u32,
    anchor_txid: &str,
) -> std::io::Result<()> {
    let dir = dir.as_ref();
    std::fs::create_dir_all(dir)?;

    let key = dev_sealing_key();
    let sealed = capsule::seal_seed(&key, &Secret::new(DEV_SEED), &mut rand::rngs::SysRng)
        .map_err(std::io::Error::other)?;
    let blob = capsule::serialize_capsule(&sealed).expect("a fresh capsule serializes");
    std::fs::write(dir.join("zns_seed.capsule"), blob)?;

    let manifest = format!(
        "network = \"{}\"\n\
         seed_fingerprint = \"{}\"\n\
         anchor_txid = \"{anchor_txid}\"\n\
         birthday = {birthday}\n",
        crate::network_label(zcash_protocol::consensus::NetworkType::Regtest),
        dev_seed_fingerprint(),
    );
    std::fs::write(dir.join(crate::custody::FILE), manifest)
}
