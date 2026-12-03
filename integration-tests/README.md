# zns-integration-tests

Local process harness for the Zcash Name Service: `zebrad` (regtest), a real
[`zallet`](https://github.com/zcash/zallet) wallet as the user, and
`zns-mint`. Mint is built with `--features regtest` from this workspace
(override with `$ZNS_MINT_BIN`). If no capsule is provided, the harness
seals an all-zero seed with the public test key.

Before mint starts, a funder **Zallet wallet** mines coinbase on the empty
chain and shields it, then pays the user's wallet and the all-zero-seed
Treasury t-addr by transfer. The Treasury's keys publish a **dev**
ceremony: 40 zero-value Registry Ironwood notes plus a Treasury Ironwood
note. That first Ironwood bundle is 42 actions (proving takes a couple of
minutes).

The wallets are Zallet (`$ZALLET_BIN`, or `zallet-zebra` on `$PATH`):
build the zebra backend of a zallet checkout with
`cargo build --locked --release` in `backends/zebra` and point `ZALLET_BIN`
at `target/release/zallet-zebra`. Use the zebrad release and zallet commit
that `.github/actions/e2e-setup/action.yml` pins. The user pays requests through
`z_sendfromaccount`.

Both tests are built on the `fixture` module and need the `chain` feature
(`cargo test --features chain --test happy_path`). The Daily workflow runs
both:

- `tests/happy_path.rs`: claim → update → release.
- `tests/reorg.rs`: the mint's queues across live reorgs.

## Vector tests

The vector tests need no chain; CI runs them on every pull request. Each
checks `zns-canon` (and the mint, where it calls canon) against something
from outside the code. A contract keeps its cases in
`tests/fixtures/<contract>/vectors.json`, next to the artefacts they name,
and every case says where it came from.

- `tests/identity.rs`: the identity commitment and `zns_mint_identity.json`.
- `tests/genesis.rs`: `zns_genesis_record.json` and its `report_data`,
  from the custody manifest's anchor text.
- `tests/access_code.rs`: the vectors zns-keygen, the issuer's tool and the
  spec pin, from the seed to the six digits.
- `tests/attestation.rs`: a real AMD Milan report and VCEK, altered copies,
  and the launch policy and SNP floors.
- `tests/release.rs`: the real zns-deployment v0.1.2 release, and a real
  release from another org that must be refused.

A verifier's vectors must hold an accept case and a refuse case
(`support::require_both_sides`): a check that refuses everything would pass
every refuse case. A case says `"expect": "accept"`,
`"expect": {"refuse": "<message>"}` or
`"expect": {"refuse_starting": "<prefix>"}` (`support::Expect`):

- `refuse` must equal the verifier's whole message, so a refusal by any
  other check, or with other words, fails. A blank one does not load
  (`support::Reason`).
- `refuse_starting` is only for a message that ends with an upstream crate's
  text, such as `sev`'s signature error, which this repository does not pin.
  The prefix must be all of our own text, ending with the `": "` where it
  hands over (`support::Prefix`); a shorter one does not load.

Every file is read strictly, so a mistake in it fails at load instead of
quietly checking less:

- An empty list of cases does not load (`support::Cases`).
- A key the test does not know does not load (`deny_unknown_fields`): a
  misspelled optional key would otherwise drop the check it switches on.
- Every case needs a `source`, which failures print.
- A hex field is read into exactly its width (`support::HexU8`,
  `support::HexU64`): `"0x11c"` for an 8-bit field does not load instead of
  being cut down to `0x1c`.

## License

MIT. See [LICENSE](LICENSE).
