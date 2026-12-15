use std::convert::Infallible;

use orchard::note::Nullifier;
use time::Timestamp;
use zcash_client_backend::scanning::full::{decrypt_block, scan_block};
use zcash_client_backend::scanning::SpendIdentifiers;
use zcash_keys::keys::transparent::TransparentKeyScope;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;
use zip32::AccountId;

use crate::note::decrypt_name_notes;
use crate::note::request::{decrypt_treasury_memos, MintInbound};
use crate::registry::{Registry, RegistryOutput};
use crate::wallet::{Wallet, WalletError};
use crate::zcash::mtp::MtpTracker;
use crate::{MintKeys, Network, NETWORK, REGISTRY_ACCOUNT};

pub fn apply(
    keys: &MintKeys,
    block: Block,
    height: BlockHeight,
    wallet: &mut Wallet<Network>,
    registry: &mut Registry,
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

    for wtx in scanned.transactions() {
        let txid = wtx.txid();
        let nfs: Vec<Nullifier> = wtx
            .ironwood_spends()
            .iter()
            .map(|spend| *spend.nf())
            .collect();
        let outputs: Vec<RegistryOutput> = wtx
            .ironwood_outputs()
            .iter()
            .filter(|output| *output.account_id() == REGISTRY_ACCOUNT)
            .map(|output| RegistryOutput {
                index: output.index(),
                value: output.note().0.value().inner(),
                nullifier: output.nf().copied(),
            })
            .collect();
        let notes: Vec<_> = candidates
            .iter()
            .filter(|candidate| candidate.txid == txid)
            .collect();
        registry.apply_transaction(height, &nfs, &outputs, &notes);
    }

    if let Err(error) = wallet.put_blocks_after(&cursor, vec![scanned]) {
        match error {
            WalletError::UnexpectedOrchardReceive => {
                panic!("FATAL: ordinary-Orchard receive — consensus violation or key compromise")
            }
            error => panic!("FATAL: wallet block commit failed: {error}"),
        }
    }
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
