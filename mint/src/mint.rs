//! Shared protocol logic for ZNS minting and wallet operations.

use std::collections::BTreeMap;
use std::convert::Infallible;

use orchard::note::Nullifier;
use time::Timestamp;
use transparent::keys::TransparentKeyScope;
use zcash_client_backend::scanning::full::{decrypt_block, scan_block};
use zcash_client_backend::scanning::SpendIdentifiers;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;
use zip32::AccountId;

use crate::note::request::{decrypt_treasury_memos, MintInbound};
use crate::note::{decrypt_name_notes, NameCommitment};
use crate::wallet::{Wallet, WalletError};
use crate::zcash::mtp::MtpTracker;
use crate::{registry, MintKeys, Network, NETWORK, REGISTRY_ACCOUNT};

// ---------------------------------------------------------------------------
// Block application
// ---------------------------------------------------------------------------

/// Applies one verified canonical successor to every faculty: scan, clock,
/// Registry law, wallet commit, and Treasury decode.
/// Returns Treasury arrivals, which the caller routes, and the block's
/// MTP, the time the law judged it at.
/// Never fetches, never broadcasts.
pub fn apply_block(
    keys: &MintKeys,
    block: Block,
    height: BlockHeight,
    wallet: &mut Wallet<Network>,
    registry: &mut registry::Registry,
    mtp: &mut MtpTracker,
) -> (Vec<(TxId, MintInbound, Zatoshis)>, Timestamp) {
    let cursor = wallet.tip();
    assert_eq!(
        height,
        cursor.block_height() + 1,
        "FATAL: block height does not follow the applied cursor"
    );
    assert_eq!(
        block.header().prev_block,
        cursor.block_hash(),
        "FATAL: fetched block does not continue the applied cursor"
    );

    let block_mtp = mtp
        .admit(height, block.header().time)
        .unwrap_or_else(|reason| panic!("FATAL: {reason} at height {}", u32::from(height)));
    let candidates = decrypt_name_notes(&block, &keys.registry);
    let treasury_memos = decrypt_treasury_memos(&block, height, &keys.treasury);

    let (header, batches) = decrypt_block(&NETWORK, block, wallet.scanning_keys());
    let spend_identifiers = SpendIdentifiers::unspent(wallet)
        .expect("FATAL: wallet could not expose its unspent nullifiers");
    let scanned = scan_block(
        &NETWORK,
        height,
        &header,
        batches,
        wallet.scanning_keys(),
        &spend_identifiers,
        Some(&cursor),
        |_| Ok::<Option<(AccountId, Option<TransparentKeyScope>)>, Infallible>(None),
    )
    .expect("FATAL: a canonical block failed deterministic wallet scanning");

    // The confirmation pass: the scanner's transactions in block order.
    // Two claims for one name in the same block: the lower vtx is
    // offered first and wins. The loser's payment is not returned.
    // Sequencing is here; the law is the Registry's.
    let mut notes_by_tx: BTreeMap<TxId, Vec<usize>> = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        notes_by_tx.entry(candidate.txid).or_default().push(index);
    }
    for notes in notes_by_tx.values_mut() {
        notes.sort_by_key(|index| candidates[*index].action_index);
    }

    for wtx in scanned.transactions() {
        let txid = wtx.txid();
        let nfs: Vec<Nullifier> = wtx
            .ironwood_spends()
            .iter()
            .map(|spend| *spend.nf())
            .collect();
        let registry_outputs: Vec<_> = wtx
            .ironwood_outputs()
            .iter()
            .filter(|output| *output.account_id() == REGISTRY_ACCOUNT)
            .collect();

        // A keygen-shaped transaction fills the pool's empty slots. A
        // claim's successor enters through `accept_claim`.
        let name_notes = notes_by_tx.get(&txid).map(Vec::len).unwrap_or(0);
        let ceremony: Vec<_> = registry_outputs
            .iter()
            .filter(|output| output.note().0.value().inner() == 0)
            .filter_map(|output| output.nf().copied())
            .collect();
        if registry::is_ceremony_fill(ceremony.len(), name_notes) {
            registry.adopt_anchors(height, ceremony);
        }

        let notes: &[usize] = notes_by_tx.get(&txid).map(Vec::as_slice).unwrap_or(&[]);
        match notes {
            [index] => {
                let candidate = &candidates[*index];
                if candidate.payload.action().is_claim() {
                    // The successor anchor: besides its Name Note, a backed
                    // claim creates exactly one zero-value Registry output.
                    let others: Vec<_> = registry_outputs
                        .iter()
                        .filter(|output| output.index() != candidate.action_index)
                        .collect();
                    let successor = match others.as_slice() {
                        [only] if only.note().0.value().inner() == 0 => only.nf().copied(),
                        _ => None,
                    };
                    registry.accept_claim(
                        &candidate.payload,
                        NameCommitment::from_cmx(candidate.cmx),
                        candidate.nullifier,
                        successor,
                        &nfs,
                        height,
                    );
                } else {
                    registry.accept_transition(
                        &candidate.payload,
                        NameCommitment::from_cmx(candidate.cmx),
                        candidate.nullifier,
                        &nfs,
                        height,
                    );
                }
            }
            _ => registry.follow_spends(&nfs, height),
        }
    }

    if let Err(error) = wallet.put_blocks_after(&cursor, vec![scanned]) {
        match error {
            WalletError::UnexpectedOrchardReceive => {
                panic!("FATAL: ordinary-Orchard receive — consensus violation or key compromise")
            }
            error => panic!("FATAL: wallet block commit failed: {error}"),
        }
    }
    // The scanner drops note plaintexts, so Treasury memos decode
    // here, once per block, into arrivals; the block remains the
    // durable record. Decisions belong to the run loop. The mempool
    // quick path reads the same memos earlier and ephemerally; it
    // records nothing — this pass stays the only intake.
    let arrivals = treasury_memos
        .into_iter()
        .map(|(txid, paid, memo)| (txid, MintInbound::decode(&NETWORK, &memo), paid))
        .collect();
    let applied_tip = wallet.tip();
    tracing::debug!(
        height = u32::from(applied_tip.block_height()),
        hash = %applied_tip.block_hash(),
        "canonical block applied"
    );
    (arrivals, block_mtp)
}
