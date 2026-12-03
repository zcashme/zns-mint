//! What the Treasury paid to an address, read from the chain and Zebra's
//! mempool with the Treasury's own keys, never from the mint's log.
//!
//! The mint sends with the Treasury's outgoing viewing key, so upstream
//! `decrypt_transaction` recovers every output it paid, in every pool.

use std::collections::HashMap;
use std::io::Cursor;

use anyhow::{anyhow, Context, Result};
use serde_json::json;
use zcash_client_backend::decrypt_transaction;
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BlockHeight, BranchId};

use super::verify::read_block;
use super::{account_usk, regtest_network, DEV_SEED};
use crate::Zebrad;

/// One Treasury output of value to the address asked about.
#[derive(Debug)]
pub struct Payout {
    pub txid: String,
    pub zats: u64,
}

/// Every Treasury output of value to `ua` mined in `[from, tip]` or waiting
/// in Zebra's mempool.
pub(crate) async fn treasury_payouts_to(
    zebra: &Zebrad,
    ua: &str,
    from: u32,
) -> Result<Vec<Payout>> {
    let network = regtest_network();
    let receivers = Receivers::of(ua)?;
    let keys = HashMap::from([(
        0u32,
        account_usk(&network, &DEV_SEED, 0)?.to_unified_full_viewing_key(),
    )]);

    let tip = zebra.tip_height().await?;
    let mut payouts = Vec::new();
    for height in from..=tip {
        let block = read_block(zebra, height).await?;
        for tx in block.vtx() {
            receivers.collect(tx, Some(height), tip, &keys, &mut payouts);
        }
    }
    for tx in mempool(zebra, tip).await? {
        receivers.collect(&tx, None, tip, &keys, &mut payouts);
    }
    Ok(payouts)
}

/// The shielded receivers of one unified address.
struct Receivers {
    orchard: Option<[u8; 43]>,
    sapling: Option<[u8; 43]>,
}

impl Receivers {
    fn of(ua: &str) -> Result<Self> {
        match Address::decode(&regtest_network(), ua) {
            Some(Address::Unified(ua)) => Ok(Self {
                orchard: ua.orchard().map(|a| a.to_raw_address_bytes()),
                sapling: ua.sapling().map(|a| a.to_bytes()),
            }),
            _ => Err(anyhow!("{ua} is not a unified address")),
        }
    }

    fn collect(
        &self,
        tx: &Transaction,
        height: Option<u32>,
        tip: u32,
        keys: &HashMap<u32, UnifiedFullViewingKey>,
        payouts: &mut Vec<Payout>,
    ) {
        let decrypted = decrypt_transaction(
            &regtest_network(),
            height.map(BlockHeight::from_u32),
            Some(BlockHeight::from_u32(tip)),
            tx,
            keys,
        );
        let txid = tx.txid().to_string();
        let mut push = |zats: u64| {
            if zats > 0 {
                payouts.push(Payout {
                    txid: txid.clone(),
                    zats,
                });
            }
        };
        for output in decrypted.sapling_outputs() {
            if Some(output.note().recipient().to_bytes()) == self.sapling {
                push(output.note_value().into_u64());
            }
        }
        for output in decrypted
            .orchard_outputs()
            .iter()
            .chain(decrypted.ironwood_outputs())
        {
            let (note, _pool) = output.note();
            if Some(note.recipient().to_raw_address_bytes()) == self.orchard {
                push(note.value().inner());
            }
        }
    }
}

/// Every transaction waiting in Zebra's mempool.
async fn mempool(zebra: &Zebrad, tip: u32) -> Result<Vec<Transaction>> {
    let branch = BranchId::for_height(&regtest_network(), BlockHeight::from_u32(tip + 1));
    let txids = zebra
        .rpc("getrawmempool", json!([]))
        .await
        .context("getrawmempool")?;
    let txids = txids
        .as_array()
        .ok_or_else(|| anyhow!("getrawmempool was not a list: {txids}"))?;
    let mut txs = Vec::new();
    for txid in txids {
        let txid = txid
            .as_str()
            .ok_or_else(|| anyhow!("getrawmempool txid was not a string"))?;
        let raw = zebra.raw_transaction(txid).await?;
        let bytes = hex::decode(&raw).with_context(|| format!("decode mempool tx {txid}"))?;
        txs.push(
            Transaction::read(Cursor::new(bytes), branch)
                .with_context(|| format!("parse mempool tx {txid}"))?,
        );
    }
    Ok(txs)
}
