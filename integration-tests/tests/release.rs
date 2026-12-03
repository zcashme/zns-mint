//! Release provenance: `tests/fixtures/release/vectors.json`.

mod support;

use serde::Deserialize;
use support::Expect;
use zns_canon::upgrade::{verify_zcashme_asset, verify_zcashme_digest, ZcashmeRelease};

const CONTRACT: &str = "release";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    release: support::Cases<Release>,
}

/// A case without `repository` and `workflow` is a release of
/// [`ZcashmeRelease::deployment`], the one a migration trusts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    name: String,
    source: String,
    asset: Option<String>,
    bundle: String,
    repository: Option<String>,
    workflow: Option<String>,
    tag: String,
    digest: String,
    expect: Expect,
}

#[test]
fn release() {
    let v: Vectors = support::load(CONTRACT);
    support::require_both_sides(CONTRACT, v.release.iter().map(|c| &c.expect));
    for case in &v.release {
        let bundle = support::fixture(CONTRACT, &case.bundle);
        let release = match (&case.repository, &case.workflow) {
            (Some(repository), Some(workflow)) => ZcashmeRelease {
                repository,
                workflow,
                bundle: &bundle,
            },
            (None, None) => ZcashmeRelease::deployment(&bundle),
            _ => panic!(
                "{}: name both repository and workflow, or neither",
                case.name
            ),
        };
        let digest = support::hex32(&case.digest);
        let result = match &case.asset {
            // The asset itself: its SHA-256 must be the digest the case pins.
            Some(asset) => {
                verify_zcashme_asset(&support::fixture(CONTRACT, asset), &release, &case.tag).map(
                    |got| assert_eq!(got, digest, "{} ({}): asset digest", case.name, case.source),
                )
            }
            None => verify_zcashme_digest(&digest, &release, &case.tag),
        };
        support::verdict(&case.name, &case.source, &case.expect, result);
    }
}
