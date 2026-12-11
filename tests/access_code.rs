//! Access codes: `vectors/access_code/vectors.json`.

use zns_vectors as vectors;

use serde::Deserialize;
use x25519_dalek::{PublicKey, StaticSecret};
use zns_canon::access_code::{code, purpose, purpose_key, seed_scalar};
use zns_mint::note::Name;
use zns_mint::registry::protection::{AccessCode, AccessCodeDerivationKey};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    seed_scalar: vectors::Cases<SeedScalar>,
    purpose: vectors::Cases<Purpose>,
    code: vectors::Cases<Code>,
    seed_to_code: vectors::Cases<SeedToCode>,
    accepts: vectors::Cases<Accepts>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedScalar {
    name: String,
    source: String,
    seed: String,
    scalar: String,
    public: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purpose {
    name: String,
    source: String,
    shared: String,
    purpose: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    name: String,
    source: String,
    purpose_key: String,
    label: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedToCode {
    name: String,
    source: String,
    seed: String,
    purpose_key: String,
    label: String,
    code: String,
}

/// What the mint's gate decides for a protected name: `offered` is the
/// code the claim names, or `None` when it names none.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Accepts {
    name: String,
    source: String,
    seed: String,
    label: String,
    offered: Option<String>,
    accepted: bool,
}

fn six_digits(n: u32) -> String {
    format!("{n:06}")
}

#[test]
fn seed_scalar_and_public_key() {
    for v in vectors::load::<Vectors>("access_code").seed_scalar {
        let scalar = seed_scalar(&vectors::hex32(&v.seed));
        assert_eq!(hex::encode(*scalar), v.scalar, "{} ({})", v.name, v.source);
        let public = PublicKey::from(&StaticSecret::from(*scalar));
        assert_eq!(
            hex::encode(public.to_bytes()),
            v.public,
            "{} ({})",
            v.name,
            v.source
        );
    }
}

#[test]
fn purpose_step() {
    for v in vectors::load::<Vectors>("access_code").purpose {
        let got = purpose(&vectors::hex32(&v.shared));
        assert_eq!(hex::encode(*got), v.purpose, "{} ({})", v.name, v.source);
    }
}

#[test]
fn code_from_purpose_key() {
    for v in vectors::load::<Vectors>("access_code").code {
        let got = code(&vectors::hex32(&v.purpose_key), &v.label);
        assert_eq!(six_digits(got), v.code, "{} ({})", v.name, v.source);
    }
}

/// From the seed to the code, through canon and through the mint's own
/// key, so the mint cannot judge codes with anything canon does not.
#[test]
fn code_from_seed() {
    for v in vectors::load::<Vectors>("access_code").seed_to_code {
        let seed = vectors::hex32(&v.seed);
        assert_eq!(
            hex::encode(*purpose_key(&seed)),
            v.purpose_key,
            "{} ({})",
            v.name,
            v.source
        );
        let name = Name::parse(&v.label).expect("valid name");
        let digits = AccessCodeDerivationKey::from_seed(&seed)
            .derive(&name)
            .digits();
        assert_eq!(digits, v.code.as_bytes(), "{} ({})", v.name, v.source);
    }
}

/// The gate `main.rs` calls for a protected name. Like a verifier, it is only
/// pinned by both sides: a gate that refuses everything passes every refuse
/// case.
#[test]
fn accepts() {
    let cases = vectors::load::<Vectors>("access_code").accepts;
    assert!(
        cases.iter().any(|c| c.accepted) && cases.iter().any(|c| !c.accepted),
        "access_code: the gate's vectors need an accept case and a refuse case"
    );
    for v in cases {
        let key = AccessCodeDerivationKey::from_seed(&vectors::hex32(&v.seed));
        let name = Name::parse(&v.label).expect("valid name");
        let offered = v
            .offered
            .as_deref()
            .map(|s| AccessCode::parse(s).expect("six digits"));
        assert_eq!(
            key.accepts(&name, offered.as_ref()),
            v.accepted,
            "{} ({})",
            v.name,
            v.source
        );
    }
}
