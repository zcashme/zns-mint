//! Access codes: `tests/fixtures/access_code/vectors.json`.

mod support;

use serde::Deserialize;
use x25519_dalek::{PublicKey, StaticSecret};
use zns_canon::access_code::{code, purpose, purpose_key, seed_scalar};
use zns_mint::mint::presale::AccessCodeDerivationKey;
use zns_mint::mint::Name;

#[derive(Deserialize)]
struct Vectors {
    seed_scalar: Vec<SeedScalar>,
    purpose: Vec<Purpose>,
    code: Vec<Code>,
    seed_to_code: Vec<SeedToCode>,
}

#[derive(Deserialize)]
struct SeedScalar {
    name: String,
    seed: String,
    scalar: String,
    public: String,
}

#[derive(Deserialize)]
struct Purpose {
    name: String,
    shared: String,
    purpose: String,
}

#[derive(Deserialize)]
struct Code {
    name: String,
    purpose_key: String,
    label: String,
    code: String,
}

#[derive(Deserialize)]
struct SeedToCode {
    name: String,
    seed: String,
    purpose_key: String,
    label: String,
    code: String,
}

fn six_digits(n: u32) -> String {
    format!("{n:06}")
}

#[test]
fn seed_scalar_and_public_key() {
    for v in support::load::<Vectors>("access_code").seed_scalar {
        let scalar = seed_scalar(&support::hex32(&v.seed));
        assert_eq!(hex::encode(*scalar), v.scalar, "{}", v.name);
        let public = PublicKey::from(&StaticSecret::from(*scalar));
        assert_eq!(hex::encode(public.to_bytes()), v.public, "{}", v.name);
    }
}

#[test]
fn purpose_step() {
    for v in support::load::<Vectors>("access_code").purpose {
        let got = purpose(&support::hex32(&v.shared));
        assert_eq!(hex::encode(*got), v.purpose, "{}", v.name);
    }
}

#[test]
fn code_from_purpose_key() {
    for v in support::load::<Vectors>("access_code").code {
        let got = code(&support::hex32(&v.purpose_key), &v.label);
        assert_eq!(six_digits(got), v.code, "{}", v.name);
    }
}

/// From the seed to the code, through canon and through the mint's own
/// key, so the mint cannot judge codes with anything canon does not.
#[test]
fn code_from_seed() {
    for v in support::load::<Vectors>("access_code").seed_to_code {
        let seed = support::hex32(&v.seed);
        assert_eq!(
            hex::encode(*purpose_key(&seed)),
            v.purpose_key,
            "{}",
            v.name
        );
        let name = Name::parse(&v.label).expect("valid name");
        let digits = AccessCodeDerivationKey::from_seed(&seed)
            .derive(&name)
            .digits();
        assert_eq!(digits, v.code.as_bytes(), "{}", v.name);
    }
}
