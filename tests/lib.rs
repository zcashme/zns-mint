//! The vector tests' loader. Each contract keeps its cases in
//! `vectors/<contract>/vectors.json`, next to the artefacts they
//! name. A case says where it came from; the test only replays it.
//!
//! Every file is read strictly, so a mistake in it fails at load instead of
//! quietly checking less. Each test's case types deny unknown keys, since a
//! misspelled optional key would drop the check it switches on, and require
//! a `source`, which failures print.

use std::fmt::Display;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::Deserialize;

fn dir(contract: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(contract)
}

/// `vectors/<contract>/vectors.json`.
pub fn load<T: DeserializeOwned>(contract: &str) -> T {
    let path = dir(contract).join("vectors.json");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// An artefact a case names, from the contract's own folder.
pub fn artefact(contract: &str, file: &str) -> Vec<u8> {
    let path = dir(contract).join(file);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// A contract's list of cases. An empty list does not load: a test that
/// loops over no cases passes without checking anything.
#[derive(Deserialize)]
#[serde(try_from = "Vec<T>")]
pub struct Cases<T>(Vec<T>);

impl<T> TryFrom<Vec<T>> for Cases<T> {
    type Error = &'static str;

    fn try_from(cases: Vec<T>) -> Result<Self, Self::Error> {
        if cases.is_empty() {
            return Err("a list of cases is empty");
        }
        Ok(Self(cases))
    }
}

impl<T> std::ops::Deref for Cases<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T> IntoIterator for Cases<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a Cases<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// A `0x`-prefixed hex number, read into exactly the width it has: one that
/// does not fit fails at load instead of being cut down to its low bits.
fn hex_number(s: &str, bits: u32) -> Result<u64, String> {
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("{s:?} is not a 0x-prefixed hex number"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{s:?} is not a 0x-prefixed hex number"));
    }
    let n = u64::from_str_radix(digits, 16).map_err(|_| format!("{s} does not fit in 64 bits"))?;
    if bits < 64 && n >> bits != 0 {
        return Err(format!("{s} does not fit in {bits} bits"));
    }
    Ok(n)
}

/// An 8-bit field written in hex, such as a CPUID family or an SNP TCB.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct HexU8(pub u8);

impl TryFrom<String> for HexU8 {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Ok(Self(hex_number(&s, 8)? as u8))
    }
}

/// A 64-bit field written in hex, such as an SNP guest policy.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct HexU64(pub u64);

impl TryFrom<String> for HexU64 {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Ok(Self(hex_number(&s, 64)?))
    }
}

pub fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| panic!("not 32 bytes of hex: {s}"))
}

/// What a verifier must do with a case:
///
/// - `"accept"`;
/// - `{"refuse": "<message>"}`: refuse with exactly this message;
/// - `{"refuse_starting": "<prefix>"}`: refuse with a message that starts with
///   this, for a message whose end comes from an upstream crate (such as
///   `sev`'s signature error), which this repository does not pin.
///
/// A refusal without its reason does not load, so it cannot pass for any
/// reason.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Expect {
    Accept,
    Refuse(Reason),
    RefuseStarting(Prefix),
}

/// The message a refusal must contain. A blank one does not load: every
/// message contains the empty string, so it would accept any refusal.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub struct Reason(String);

impl TryFrom<String> for Reason {
    type Error = &'static str;

    fn try_from(reason: String) -> Result<Self, Self::Error> {
        if reason.trim().is_empty() {
            return Err("a refuse case's error is blank");
        }
        Ok(Self(reason))
    }
}

/// Our own text of a message whose end comes from an upstream crate. It must
/// end with `": "`, where our `format!("...: {e}")` hands over: a shorter
/// prefix would leave part of our own message unchecked.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub struct Prefix(String);

impl TryFrom<String> for Prefix {
    type Error = &'static str;

    fn try_from(prefix: String) -> Result<Self, Self::Error> {
        if !prefix.ends_with(": ") || prefix.trim_end_matches(": ").trim().is_empty() {
            return Err("a refuse_starting prefix must be our whole text, ending with \": \"");
        }
        Ok(Self(prefix))
    }
}

/// A verifier is only pinned by both sides: a check that refuses
/// everything passes every refuse case, and one that accepts everything
/// passes every accept case.
pub fn require_both_sides<'a>(contract: &str, expects: impl IntoIterator<Item = &'a Expect>) {
    let expects: Vec<&Expect> = expects.into_iter().collect();
    assert!(
        expects.iter().any(|e| matches!(e, Expect::Accept))
            && expects
                .iter()
                .any(|e| matches!(e, Expect::Refuse(_) | Expect::RefuseStarting(_))),
        "{contract}: a verifier's vectors need an accept case and a refuse case"
    );
}

/// Compare a verdict with the case. A refusal must give the case's reason,
/// so a refusal for some other reason fails. `source` is where the case
/// came from, so a failure says what it disagrees with.
pub fn verdict<E: Display>(name: &str, source: &str, expect: &Expect, result: Result<(), E>) {
    match (expect, result) {
        (Expect::Accept, Ok(())) => {}
        (Expect::Accept, Err(e)) => {
            panic!("{name} ({source}): refused, expected accept: {e}")
        }
        (Expect::Refuse(_) | Expect::RefuseStarting(_), Ok(())) => {
            panic!("{name} ({source}): accepted, expected refuse")
        }
        (Expect::Refuse(error), Err(e)) => {
            let message = e.to_string();
            assert!(
                message == error.0,
                "{name} ({source}): refused with another message: {message:?} (expected exactly {:?})",
                error.0
            );
        }
        (Expect::RefuseStarting(prefix), Err(e)) => {
            let message = e.to_string();
            assert!(
                message.starts_with(prefix.0.as_str()),
                "{name} ({source}): refused with another message: {message:?} (expected it to start with {:?})",
                prefix.0
            );
        }
    }
}
