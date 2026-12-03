//! The genesis document: `tests/fixtures/genesis/vectors.json`.

mod support;

use serde::Deserialize;
use zns_canon::genesis::{self, GenesisRecord, NetworkId};

#[derive(Deserialize)]
struct Vectors {
    document: Vec<Document>,
}

#[derive(Deserialize)]
struct Document {
    name: String,
    record: Record,
    report: String,
    document: String,
}

#[derive(Deserialize)]
struct Record {
    version: u32,
    network: String,
    seed_fingerprint: String,
    capsule_hash: String,
    anchor_txid: String,
    birthday: u32,
}

impl Record {
    fn parse(&self) -> GenesisRecord {
        GenesisRecord {
            version: self.version,
            network: match self.network.as_str() {
                "mainnet" => NetworkId::Mainnet,
                "testnet" => NetworkId::Testnet,
                other => panic!("no genesis network {other}"),
            },
            seed_fingerprint: support::hex32(&self.seed_fingerprint),
            capsule_hash: support::hex32(&self.capsule_hash),
            anchor_txid: support::hex32(&self.anchor_txid),
            birthday: self.birthday,
        }
    }
}

#[test]
fn document() {
    for v in support::load::<Vectors>("genesis").document {
        let report = hex::decode(&v.report).expect("report hex");
        let got = genesis::document(&v.record.parse(), &report);
        assert_eq!(
            String::from_utf8(got).expect("utf-8"),
            v.document,
            "{}",
            v.name
        );
    }
}
