use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tempfile::TempDir;

use crate::binaries::{cargo_build_bin, mint_bin_override, repo_root};
use crate::child::ChildProcess;

const MINT_DEV_OPT: &[&str] = &[
    "--config",
    "profile.dev.package.orchard.opt-level=3",
    "--config",
    "profile.dev.package.halo2_proofs.opt-level=3",
    "--config",
    "profile.dev.package.halo2_gadgets.opt-level=3",
];

pub struct Mint {
    child: ChildProcess,
    _dir: TempDir,
}

impl Mint {
    pub fn build() -> Result<PathBuf> {
        if let Some(bin) = mint_bin_override() {
            return Ok(bin);
        }
        cargo_build_bin(
            &repo_root(),
            "zns-mint",
            &["-p", "zns-mint", "--features", "regtest"],
            MINT_DEV_OPT,
        )
    }

    pub async fn start(bin: PathBuf, birthday: u32, txid: &str) -> Result<Self> {
        let dir = tempfile::tempdir().context("create mint dir")?;
        let keys = dir.path().join("keys");
        zns_canon::regtest::write_dev_keys(&keys, birthday, txid).context("write dev keys/")?;
        let dest = keys.join("zns_seed.capsule");
        if let Some(capsule) = capsule_source() {
            let blob = zns_canon::capsule::read_capsule_file(&capsule)
                .with_context(|| format!("read capsule {}", capsule.display()))?;
            let sealed = zns_canon::capsule::parse_capsule(&blob)
                .with_context(|| format!("parse capsule {}", capsule.display()))?;
            if sealed.fingerprint != zns_canon::regtest::dev_seed_fingerprint().to_bytes() {
                bail!("override capsule does not seal the dev seed");
            }
            std::fs::copy(&capsule, &dest)
                .with_context(|| format!("copy capsule from {}", capsule.display()))?;
        }

        let log = dir.path().join("mint.stderr");
        let file = std::fs::File::create(&log).context("create mint.stderr")?;
        let file2 = file.try_clone().context("clone mint.stderr")?;

        let child = Command::new(&bin)
            .current_dir(dir.path())
            .env(
                "RUST_LOG",
                std::env::var("RUST_LOG").unwrap_or_else(|_| "zns_mint=debug".into()),
            )
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(file2))
            .spawn()
            .with_context(|| format!("spawn zns-mint ({})", bin.display()))?;

        let mint = Mint {
            child: ChildProcess::new("zns-mint", child, Some(log)),
            _dir: dir,
        };

        tokio::time::sleep(Duration::from_secs(15)).await;
        Ok(mint)
    }

    pub fn is_running(&mut self) -> bool {
        self.child.is_running()
    }

    pub fn exit_detail(&self) -> String {
        self.child.exit_detail()
    }

    pub fn log_text(&self) -> String {
        self.child.log_text()
    }

    pub async fn wait_until_live(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            let log = self.log_text();
            if log.contains("mint awaiting Zebra tips") {
                return Ok(());
            }
            if log.contains("FATAL") {
                bail!("mint fatal during boot:\n{}", self.exit_detail());
            }
            if !self.is_running() {
                bail!("mint exited before becoming live:\n{}", self.exit_detail());
            }
            if Instant::now() >= deadline {
                bail!(
                    "mint did not reach run loop within 300s:\n{}",
                    self.exit_detail()
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub(crate) async fn request_state(&self, name: &str) -> Result<Option<u8>> {
        let body = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .context("metrics client")?
            .get("http://127.0.0.1:9464/")
            .send()
            .await
            .context("scrape mint metrics")?
            .error_for_status()
            .context("mint metrics status")?
            .text()
            .await
            .context("read mint metrics")?;
        Ok(parse_request_state(&body, name))
    }
}

fn capsule_source() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("ZNS_SEED_CAPSULE") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let local = repo_root().join("keys/zns_seed.capsule");
    local.is_file().then_some(local)
}

fn parse_request_state(body: &str, name: &str) -> Option<u8> {
    let needle = format!("zns_mint_request_state{{name=\"{name}\"}}");
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with('#') || !line.starts_with(&needle) {
            continue;
        }
        return line[needle.len()..].trim().parse().ok();
    }
    None
}
