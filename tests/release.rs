//! Release provenance: `vectors/release/vectors.json`.

use zns_vectors as vectors;

use serde::Deserialize;
use zns_canon::upgrade::{verify_zcashme_asset, verify_zcashme_digest, ZcashmeRelease};
use zns_vectors::Expect;

const CONTRACT: &str = "release";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    /// What the file pins; read by people, not by the test.
    #[allow(dead_code)]
    contract: String,
    release: vectors::Cases<Release>,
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
    let v: Vectors = vectors::load(CONTRACT);
    vectors::require_both_sides(CONTRACT, v.release.iter().map(|c| &c.expect));
    for case in &v.release {
        let bundle = vectors::artefact(CONTRACT, &case.bundle);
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
        let digest = vectors::hex32(&case.digest);
        let result = match &case.asset {
            // The asset itself: its SHA-256 must be the digest the case pins.
            Some(asset) => {
                verify_zcashme_asset(&vectors::artefact(CONTRACT, asset), &release, &case.tag).map(
                    |got| assert_eq!(got, digest, "{} ({}): asset digest", case.name, case.source),
                )
            }
            None => verify_zcashme_digest(&digest, &release, &case.tag),
        };
        vectors::verdict(&case.name, &case.source, &case.expect, result);
    }
}
