use std::convert::Infallible;

use orchard::bundle::BundleVersion;
use orchard::keys::Scope;
use orchard::note::{ExtractedNoteCommitment, Nullifier};
use orchard::value::NoteValue;
use time::Timestamp;
use zcash_client_backend::data_api::wallet::decrypt_and_store_transaction;
use zcash_client_backend::data_api::{AccountBirthday, WalletRead as _};
use zcash_client_backend::scanning::full::{decrypt_block, scan_block};
use zcash_client_backend::scanning::SpendIdentifiers;
use zcash_client_backend::wallet::NoteId;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_protocol::ShieldedPool;

use crate::note::request::MintInbound;
use crate::note::{DecryptedNameNote, NameNote};
use crate::registry::{Registry, RegistryOutput};
use crate::wallet::{Wallet, WalletError};
use crate::zcash::mtp::MtpTracker;
use crate::zcash::{CanonicalBlockSource, TransportError};
use crate::{MintKeys, Network, NETWORK, REGISTRY_ACCOUNT, TREASURY_ACCOUNT};

/// Reads the chain from the mint's birthday through `to`, starting from
/// nothing.
pub async fn scan(
    source: &CanonicalBlockSource,
    keys: &MintKeys,
    birthday: &AccountBirthday,
    mut mtp: MtpTracker,
    to: BlockHeight,
) -> Result<(Wallet<Network>, Registry, MtpTracker), TransportError> {
    let mut wallet = Wallet::new(
        [
            (TREASURY_ACCOUNT, keys.treasury.fvk()),
            (REGISTRY_ACCOUNT, keys.registry.fvk()),
        ],
        birthday.clone(),
        NETWORK,
    )
    .expect("FATAL: failed to seed commitment trees from the verified Zebra checkpoint");
    let mut registry = Registry::new();
    while wallet.tip().block_height() < to {
        let height = wallet.tip().block_height() + 1;
        let block = source.canonical_block(height).await?;
        if block.header().prev_block != wallet.tip().block_hash() {
            return Err(TransportError::NotOnBestChain);
        }
        apply(keys, block, height, &mut wallet, &mut registry, &mut mtp);
    }
    Ok((wallet, registry, mtp))
}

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
    let registry_address = keys
        .registry
        .orchard_fvk()
        .to_ivk(Scope::External)
        .address_at(0u32);
    let vtx: Vec<Transaction> = block.vtx().iter().cloned().collect();

    let (header, batches) = decrypt_block(&NETWORK, block, wallet.scanning_keys());
    let spend_identifiers = SpendIdentifiers::unspent(wallet)
        .expect("FATAL: wallet could not expose its unspent nullifiers");
    let scanned = scan_block::<_, _, _, Infallible>(
        &NETWORK,
        height,
        &header,
        batches,
        wallet.scanning_keys(),
        &spend_identifiers,
        Some(&cursor),
    )
    .expect("FATAL: a canonical block failed deterministic wallet scanning");

    let mut arrivals = Vec::new();
    for wtx in scanned.transactions() {
        let txid = wtx.txid();
        let tx = vtx
            .iter()
            .find(|tx| tx.txid() == txid)
            .expect("FATAL: a scanned transaction is in its block");
        decrypt_and_store_transaction(&NETWORK, wallet, tx, Some(height))
            .expect("FATAL: wallet could not store a received transaction");
        let memo = |index: usize| {
            let index = u16::try_from(index).expect("Ironwood action index fits in u16");
            wallet
                .get_memo(NoteId::new(txid, ShieldedPool::Ironwood, index))
                .expect("FATAL: wallet could not read a stored memo")
                .map(MemoBytes::from)
        };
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
        let name_note_bundle = tx.ironwood_bundle().is_some_and(|bundle| {
            bundle.bundle_version() == BundleVersion::ironwood_v3()
                && bundle.flags().outputs_enabled()
        });
        let notes: Vec<DecryptedNameNote> = wtx
            .ironwood_outputs()
            .iter()
            .filter(|output| name_note_bundle && *output.account_id() == REGISTRY_ACCOUNT)
            .filter_map(|output| {
                let (note, _) = output.note();
                let payload = NameNote::decode(&NETWORK, memo(output.index())?.as_array())?;
                let nullifier = *output.nf()?;
                (note.rseed().as_bytes() == &payload.rseed(&NETWORK)
                    && note.value() == NoteValue::ZERO
                    && note.recipient() == registry_address)
                    .then(|| DecryptedNameNote {
                        txid,
                        action_index: output.index(),
                        cmx: ExtractedNoteCommitment::from(note.commitment()),
                        nullifier,
                        payload,
                    })
            })
            .collect();
        registry.apply_transaction(&nfs, &outputs, &notes);
        arrivals.extend(
            wtx.ironwood_outputs()
                .iter()
                .filter(|output| {
                    *output.account_id() == TREASURY_ACCOUNT
                        && output.recipient_key_scope() == Some(Scope::External)
                        && !output.is_change()
                })
                .map(|output| {
                    let paid = Zatoshis::from_u64(output.note().0.value().inner())
                        .expect("Ironwood note value is validated by consensus");
                    let inbound = memo(output.index()).map_or(MintInbound::Unrecognized, |memo| {
                        MintInbound::decode(&NETWORK, &memo)
                    });
                    (txid, inbound, paid)
                }),
        );
    }

    if let Err(error) = wallet.put_blocks_after(&cursor, vec![scanned]) {
        match error {
            WalletError::UnexpectedOrchardReceive => {
                panic!("FATAL: ordinary-Orchard receive — consensus violation or key compromise")
            }
            error => panic!("FATAL: wallet block commit failed: {error}"),
        }
    }
    let applied_tip = wallet.tip();
    tracing::debug!(
        height = u32::from(applied_tip.block_height()),
        hash = %applied_tip.block_hash(),
        "canonical block applied"
    );
    (arrivals, block_mtp)
}
