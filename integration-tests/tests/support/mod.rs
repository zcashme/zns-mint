//! Shared by the vector tests. Each contract keeps its cases in
//! `tests/fixtures/<contract>/vectors.json`, next to the artefacts they
//! name. A case says where it came from; the test only replays it.

// Each test binary uses part of this module.
#![allow(dead_code)]

use std::fmt::Display;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::Deserialize;

fn dir(contract: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(contract)
}

/// `tests/fixtures/<contract>/vectors.json`.
pub fn load<T: DeserializeOwned>(contract: &str) -> T {
    let path = dir(contract).join("vectors.json");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// An artefact a case names, from the contract's own folder.
pub fn fixture(contract: &str, file: &str) -> Vec<u8> {
    let path = dir(contract).join(file);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

pub fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| panic!("not 32 bytes of hex: {s}"))
}

/// What a verifier must do with a case: `"expect": "accept"`, or
/// `"expect": "refuse"` with the `"error"` it must refuse for. A refusal
/// without its reason does not load, so it cannot pass for any reason.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "expect", rename_all = "lowercase")]
pub enum Expect {
    Accept,
    Refuse { error: String },
}

/// A verifier is only pinned by both sides: a check that refuses
/// everything passes every refuse case, and one that accepts everything
/// passes every accept case.
pub fn require_both_sides<'a>(contract: &str, expects: impl IntoIterator<Item = &'a Expect>) {
    let expects: Vec<&Expect> = expects.into_iter().collect();
    assert!(
        expects.iter().any(|e| matches!(e, Expect::Accept))
            && expects.iter().any(|e| matches!(e, Expect::Refuse { .. })),
        "{contract}: a verifier's vectors need an accept case and a refuse case"
    );
}

/// Compare a verdict with the case. A refusal must give the case's reason,
/// so a refusal for some other reason fails.
pub fn verdict<E: Display>(name: &str, expect: &Expect, result: Result<(), E>) {
    match (expect, result) {
        (Expect::Accept, Ok(())) => {}
        (Expect::Accept, Err(e)) => panic!("{name}: refused, expected accept: {e}"),
        (Expect::Refuse { .. }, Ok(())) => panic!("{name}: accepted, expected refuse"),
        (Expect::Refuse { error }, Err(e)) => {
            let message = e.to_string();
            assert!(
                message.contains(error.as_str()),
                "{name}: refused for another reason: {message} (expected {error:?})"
            );
        }
    }
}
