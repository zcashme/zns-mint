use std::cmp::Reverse;
use std::iter;

use orchard::keys::Scope;
use orchard::note::{Note, Nullifier, RandomSeedBytes};
use orchard::tree::MerklePath;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use thiserror::Error;
use time::OffsetDateTime;
use zcash_client_backend::data_api::wallet::TargetHeight;
use zcash_client_backend::data_api::{SentTransaction, WalletWrite as _};
use zcash_client_backend::wallet::{NoteId, ReceivedNote};
use zcash_primitives::transaction::builder::{self, BuildConfig, Builder, BundlePadding};
use zcash_primitives::transaction::fees::transparent::InputSize;
use zcash_primitives::transaction::fees::zip317::{FeeError, FeeRule};
use zcash_primitives::transaction::fees::FeeRule as _;
use zcash_primitives::transaction::Transaction;
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;

use super::NameNote;
use crate::wallet::{TreeError, Wallet};
use crate::{treasury, MintKeys, Network, NETWORK, REGISTRY_ACCOUNT, TREASURY_ACCOUNT};

#[derive(Debug, Error)]
pub enum PrepareError {
    #[error("authority note is not spendable")]
    AuthorityUnavailable,
    #[error("Treasury cannot cover the fee")]
    FeeUnfunded,
    #[error("owned note has no witness at the applied tip")]
    WitnessUnavailable,
    #[error("no Ironwood anchor at the applied tip")]
    AnchorUnavailable,
    #[error("note commitment tree error: {0}")]
    Tree(#[source] TreeError),
    #[error("ZIP-317 fee calculation failed: {0}")]
    Fee(FeeError),
    #[error("Name Note transaction build failed: {0}")]
    Builder(#[source] builder::Error<FeeError>),
}

pub fn prepare(
    wallet: &mut Wallet<Network>,
    keys: &MintKeys,
    sapling_prover: &LocalTxProver,
    note: NameNote,
    authority_nf: Nullifier,
    tip: BlockHeight,
    target_height: BlockHeight,
) -> Result<(Transaction, Zatoshis), PrepareError> {
    let fee_rule = treasury::fee_rule();
    let authority = wallet
        .unspent_ironwood_note_by_nullifier(
            REGISTRY_ACCOUNT,
            authority_nf,
            TargetHeight::from(target_height),
        )
        .ok_or(PrepareError::AuthorityUnavailable)?;

    let excluded = [*authority.internal_note_id()];
    let fixed_spends = 1;
    let fixed_outputs = if note.action().is_claim() { 3 } else { 2 };

    let mut candidates =
        wallet.unspent_ironwood_notes(TREASURY_ACCOUNT, TargetHeight::from(target_height));
    candidates.retain(|n| !excluded.contains(n.internal_note_id()));
    candidates.sort_by_key(|n| Reverse(n.note().value().inner()));

    let mut fee_notes = Vec::new();
    let mut fee_funding = Zatoshis::ZERO;
    let transaction_fee = loop {
        let action_count = (fixed_spends + fee_notes.len()).max(fixed_outputs).max(2);
        let f = fee(&fee_rule, target_height, action_count)?;
        if fee_funding >= f {
            break f;
        }
        let Some(candidate) = candidates.get(fee_notes.len()) else {
            return Err(PrepareError::FeeUnfunded);
        };
        fee_funding = (fee_funding + zatoshis(candidate))
            .expect("Treasury balance fits in the Zcash monetary range");
        fee_notes.push((*candidate.note(), witness_at(wallet, candidate, tip)?));
    };

    let treasury_change = (fee_funding - transaction_fee).expect("fee funding covers the fee");

    let anchor = wallet
        .ironwood_anchor(tip)
        .map_err(PrepareError::Tree)?
        .ok_or(PrepareError::AnchorUnavailable)?;
    let authority_note = *authority.note();
    let authority_path = witness_at(wallet, &authority, tip)?;

    let registry_fvk = keys.registry.orchard_fvk();
    let treasury_fvk = keys.treasury.orchard_fvk();

    let mut builder = Builder::new(
        NETWORK,
        target_height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );

    builder
        .add_ironwood_spend::<FeeError>(registry_fvk.clone(), authority_note, authority_path)
        .map_err(PrepareError::Builder)?;

    for (note, path) in fee_notes {
        builder
            .add_ironwood_spend::<FeeError>(treasury_fvk.clone(), note, path)
            .map_err(PrepareError::Builder)?;
    }

    let memo =
        MemoBytes::from_bytes(&note.encode(&NETWORK)).expect("a Name Note memo is 512 bytes");
    builder
        .add_ironwood_output_with_rseed::<FeeError>(
            Some(registry_fvk.to_ovk(Scope::External)),
            registry_fvk.address_at(0u32, Scope::External),
            Zatoshis::ZERO,
            memo,
            RandomSeedBytes::from_bytes(note.rseed(&NETWORK)),
        )
        .map_err(PrepareError::Builder)?;

    if note.action().is_claim() {
        builder
            .add_ironwood_output::<FeeError>(
                Some(registry_fvk.to_ovk(Scope::External)),
                registry_fvk.address_at(0u32, Scope::External),
                Zatoshis::ZERO,
                MemoBytes::empty(),
            )
            .map_err(PrepareError::Builder)?;
    }

    if treasury_change > Zatoshis::ZERO {
        builder
            .add_ironwood_output::<FeeError>(
                Some(treasury_fvk.to_ovk(Scope::Internal)),
                treasury_fvk.address_at(0u32, Scope::Internal),
                treasury_change,
                MemoBytes::empty(),
            )
            .map_err(PrepareError::Builder)?;
    }

    let built = builder
        .build(
            &Default::default(),
            &[],
            &[keys.treasury.orchard_ask(), keys.registry.orchard_ask()],
            UnwrapErr(SysRng),
            sapling_prover,
            sapling_prover,
            &fee_rule,
        )
        .map_err(PrepareError::Builder)?;
    Ok((built.transaction().clone(), transaction_fee))
}

pub fn record_sent(
    wallet: &mut Wallet<Network>,
    transaction: &Transaction,
    target_height: BlockHeight,
    transaction_fee: Zatoshis,
) {
    let sent = SentTransaction::new(
        transaction,
        OffsetDateTime::now_utc(),
        TargetHeight::from(target_height),
        TREASURY_ACCOUNT,
        &[],
        transaction_fee,
        &[],
    );
    wallet
        .store_transactions_to_be_sent(&[sent])
        .expect("FATAL: wallet rejected a locally built transaction");
}

fn witness_at(
    wallet: &mut Wallet<Network>,
    note: &ReceivedNote<NoteId, Note>,
    tip: BlockHeight,
) -> Result<MerklePath, PrepareError> {
    let path = wallet
        .ironwood_witness(note.note_commitment_tree_position(), tip)
        .map_err(PrepareError::Tree)?
        .ok_or(PrepareError::WitnessUnavailable)?;
    Ok(MerklePath::from(path))
}

fn zatoshis(note: &ReceivedNote<NoteId, Note>) -> Zatoshis {
    Zatoshis::from_u64(note.note().value().inner())
        .expect("note values fit in the Zcash monetary range")
}

fn fee(
    fee_rule: &FeeRule,
    target_height: BlockHeight,
    ironwood_actions: usize,
) -> Result<Zatoshis, PrepareError> {
    fee_rule
        .fee_required(
            &NETWORK,
            target_height,
            iter::empty::<InputSize>(),
            iter::empty::<usize>(),
            0,
            0,
            0,
            ironwood_actions,
        )
        .map_err(PrepareError::Fee)
}
