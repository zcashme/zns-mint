use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::num::NonZeroU32;

use orchard::note::{Note as OrchardNote, Nullifier as OrchardNullifier};
use sapling::Nullifier as SaplingNullifier;
use secrecy::SecretVec;
use shardtree::error::ShardTreeError;
use thiserror::Error;
use zcash_address::ZcashAddress;
use zcash_client_backend::data_api::error::FindAccountForAddressError;
use zcash_client_backend::data_api::ll::LowLevelWalletRead;
use zcash_client_backend::data_api::locking::{LockFilter, LockedInputPolicy};
use zcash_client_backend::data_api::scanning::ScanRange;
use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, SpendPurpose, TargetHeight};
use zcash_client_backend::data_api::{
    defaults, Account as UpstreamAccount, AccountBalance, AccountPurpose, AccountSource,
    AddressInfo, Balance, BlockMetadata, InputSource, NullifierQuery, Progress, Ratio,
    ReceivedTransactionOutput, SeedRelevance, TransactionDataRequest, TransactionStatus,
    WalletRead, WalletSummary, Zip32Derivation,
};
use zcash_client_backend::scanning::ScanError;
use zcash_client_backend::wallet::{NoteId, OutputRef, ReceivedNote};
use zcash_keys::address::{Address, Receiver, UnifiedAddress};
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedIncomingViewingKey};
use zcash_primitives::block::BlockHash;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{self, BlockHeight};
use zcash_protocol::memo::Memo;
use zcash_protocol::value::{BalanceError, Zatoshis};
use zcash_protocol::{PoolType, ShieldedPool};
use zip32::{AccountId, Scope};

use super::Wallet;
use crate::treasury::fee_rule;
use crate::{REGISTRY_ACCOUNT, TREASURY_ACCOUNT};

#[derive(Clone, Debug, Error)]
pub enum WalletError {
    #[error("operation is not supported by the fixed Treasury/Registry wallet")]
    FixedAccountsOnly,
    #[error("unknown account {}", u32::from(*.0))]
    AccountUnknown(AccountId),
    #[error("chain discontinuity: {0}")]
    ChainDiscontinuity(ScanError),
    #[error("no retained checkpoint at or below height {0}")]
    TruncationTargetUnavailable(BlockHeight),
    #[error("note commitment tree error: {0}")]
    CommitmentTree(#[from] ShardTreeError<Infallible>),
    #[error("balance error: {0}")]
    Balance(#[from] BalanceError),
    #[error("not all funds in the requested pools are spendable")]
    UnspendableFunds,
    #[error("scanned ordinary-Orchard receive is not stored by this wallet")]
    UnexpectedOrchardReceive,
    #[error(
        "rescan is not supported: the wallet retains no blocks to re-scan; restart to replay from the birthday"
    )]
    RescanUnsupported,
}

impl From<Infallible> for WalletError {
    fn from(e: Infallible) -> Self {
        match e {}
    }
}

pub struct FixedAccount {
    id: AccountId,
    ufvk: UnifiedFullViewingKey,
    source: AccountSource,
    birthday: BlockHeight,
}

impl FixedAccount {
    pub(super) fn from_ufvk(
        id: AccountId,
        ufvk: UnifiedFullViewingKey,
        birthday: BlockHeight,
    ) -> Option<Self> {
        matches!(id, TREASURY_ACCOUNT | REGISTRY_ACCOUNT).then_some(Self {
            id,
            ufvk,
            birthday,
            source: AccountSource::Imported {
                purpose: AccountPurpose::Spending { derivation: None },
                key_source: None,
            },
        })
    }

    fn name(&self) -> &'static str {
        if self.id == TREASURY_ACCOUNT {
            "Treasury"
        } else {
            debug_assert_eq!(self.id, REGISTRY_ACCOUNT);
            "Registry"
        }
    }
}

impl UpstreamAccount for FixedAccount {
    type AccountId = AccountId;

    fn id(&self) -> Self::AccountId {
        self.id
    }

    fn name(&self) -> Option<&str> {
        Some(self.name())
    }

    fn birthday_height(&self) -> BlockHeight {
        self.birthday
    }

    fn source(&self) -> &AccountSource {
        &self.source
    }

    fn ufvk(&self) -> Option<&UnifiedFullViewingKey> {
        Some(&self.ufvk)
    }

    fn uivk(&self) -> UnifiedIncomingViewingKey {
        self.ufvk.to_unified_incoming_viewing_key()
    }
}

impl<P: consensus::Parameters> Wallet<P> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn add_note_to_balance(
        &self,
        balances: &mut HashMap<AccountId, AccountBalance>,
        account: AccountId,
        note_id: &NoteId,
        is_change: bool,
        value: Zatoshis,
        pool: ShieldedPool,
        target_height: TargetHeight,
        confirmations: u32,
    ) -> Result<(), WalletError> {
        let balance = balances
            .get_mut(&account)
            .expect("both fixed accounts are seeded with a zero balance");

        let mut with_pool = |f: &mut dyn FnMut(&mut Balance) -> Result<(), WalletError>| match pool
        {
            ShieldedPool::Sapling => balance.with_sapling_balance_mut(|b| f(b)),
            ShieldedPool::Orchard => balance.with_orchard_balance_mut(|b| f(b)),
            ShieldedPool::Ironwood => balance.with_ironwood_balance_mut(|b| f(b)),
        };

        if value <= fee_rule().marginal_fee(&self.network, target_height.into()) {
            return with_pool(&mut |pool_balance| Ok(pool_balance.add_uneconomic_value(value)?));
        }

        let locked = self
            .locks
            .get(&OutputRef::from(*note_id))
            .is_some_and(|(_, expiry)| *expiry >= BlockHeight::from(target_height));

        if confirmations > 0 {
            with_pool(&mut |pool_balance| {
                if is_change {
                    pool_balance.add_pending_change_value(value)?;
                } else {
                    pool_balance.add_pending_spendable_value(value)?;
                }
                Ok(())
            })
        } else if locked {
            with_pool(&mut |pool_balance| Ok(pool_balance.add_locked_value(value)?))
        } else {
            with_pool(&mut |pool_balance| Ok(pool_balance.add_spendable_value(value)?))
        }
    }
}

impl<P: consensus::Parameters> LowLevelWalletRead for Wallet<P> {
    type Error = WalletError;
    type AccountId = AccountId;
    type AccountRef = AccountId;
    type Account = FixedAccount;
    type TxRef = TxId;

    fn block_fully_scanned_height(&self) -> Result<Option<BlockHeight>, Self::Error> {
        Ok(self.blocks.last_key_value().map(|(height, _)| *height))
    }

    fn select_receiving_address(
        &self,
        _account: Self::AccountId,
        _receiver: &Receiver,
    ) -> Result<Option<ZcashAddress>, Self::Error> {
        Ok(None)
    }

    fn detect_accounts_sapling<'a>(
        &self,
        _spends: impl Iterator<Item = &'a SaplingNullifier>,
    ) -> Result<HashSet<Self::AccountId>, Self::Error> {
        Ok(HashSet::new())
    }

    fn detect_accounts_orchard<'a>(
        &self,
        _spends: impl Iterator<Item = &'a OrchardNullifier>,
    ) -> Result<HashSet<Self::AccountId>, Self::Error> {
        Ok(HashSet::new())
    }

    fn detect_accounts_ironwood<'a>(
        &self,
        spends: impl Iterator<Item = &'a OrchardNullifier>,
    ) -> Result<HashSet<Self::AccountId>, Self::Error> {
        Ok(spends
            .filter_map(|nf| self.ironwood_nullifiers.get(nf))
            .filter_map(|note_id| self.ironwood_notes.get(note_id))
            .map(|note| *note.account_id())
            .collect())
    }

    fn get_unknown_fee_spenders_of(
        &self,
        _tx_ref: Self::TxRef,
    ) -> Result<Vec<(Self::TxRef, Transaction)>, Self::Error> {
        Ok(Vec::new())
    }

    fn detect_sapling_spend(
        &self,
        _nf: &SaplingNullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        Ok(None)
    }

    fn detect_orchard_spend(
        &self,
        _nf: &OrchardNullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        Ok(None)
    }

    fn detect_ironwood_spend(
        &self,
        nf: &OrchardNullifier,
    ) -> Result<Option<Self::TxRef>, Self::Error> {
        Ok(self
            .ironwood_nullifiers
            .get(nf)
            .and_then(|note_id| self.ironwood_note_spends.get(note_id))
            .copied())
    }
}

impl<P: consensus::Parameters> WalletRead for Wallet<P> {
    type Error = WalletError;
    type AccountId = AccountId;
    type Account = FixedAccount;

    fn get_account_ids(&self) -> Result<Vec<Self::AccountId>, Self::Error> {
        Ok(self.ufvks.keys().copied().collect())
    }

    fn get_account(
        &self,
        account_id: Self::AccountId,
    ) -> Result<Option<Self::Account>, Self::Error> {
        Ok(self.ufvks.get(&account_id).and_then(|ufvk| {
            FixedAccount::from_ufvk(account_id, ufvk.clone(), self.birthday.height())
        }))
    }

    fn get_derived_account(
        &self,
        _derivation: &Zip32Derivation,
    ) -> Result<Option<Self::Account>, Self::Error> {
        Ok(None)
    }

    fn validate_seed(
        &self,
        account_id: Self::AccountId,
        _seed: &SecretVec<u8>,
    ) -> Result<bool, Self::Error> {
        match self.ufvks.get(&account_id) {
            Some(_) => Err(WalletError::FixedAccountsOnly),
            None => Ok(false),
        }
    }

    fn seed_relevance_to_derived_accounts(
        &self,
        _seed: &SecretVec<u8>,
    ) -> Result<SeedRelevance<Self::AccountId>, Self::Error> {
        Ok(SeedRelevance::NoDerivedAccounts)
    }

    fn get_account_for_ufvk(
        &self,
        ufvk: &UnifiedFullViewingKey,
    ) -> Result<Option<Self::Account>, Self::Error> {
        let queried = ufvk.to_unified_incoming_viewing_key();
        Ok(self.ufvks.iter().find_map(|(id, ufvk)| {
            (ufvk.to_unified_incoming_viewing_key() == queried)
                .then(|| FixedAccount::from_ufvk(*id, ufvk.clone(), self.birthday.height()))
                .flatten()
        }))
    }

    fn list_addresses(&self, account: Self::AccountId) -> Result<Vec<AddressInfo>, Self::Error> {
        let _ = account;
        Ok(Vec::new())
    }

    fn find_account_for_address<T: consensus::Parameters>(
        &self,
        params: &T,
        address: &Address,
    ) -> Result<Option<Self::AccountId>, FindAccountForAddressError<Self::Error>> {
        defaults::find_account_for_address(self, params, address)
    }

    fn get_last_generated_address_matching(
        &self,
        account: Self::AccountId,
        _address_filter: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, Self::Error> {
        let _ = account;
        Ok(None)
    }

    fn get_account_birthday(&self, account: Self::AccountId) -> Result<BlockHeight, Self::Error> {
        if self.ufvks.contains_key(&account) {
            Ok(self.birthday.height())
        } else {
            Err(WalletError::AccountUnknown(account))
        }
    }

    fn get_wallet_birthday(&self) -> Result<Option<BlockHeight>, Self::Error> {
        Ok(Some(self.birthday.height()))
    }

    fn get_wallet_recover_until(&self) -> Result<Option<BlockHeight>, Self::Error> {
        Ok(None)
    }

    fn get_wallet_summary(
        &self,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<Option<WalletSummary<Self::AccountId>>, Self::Error> {
        let tip = self.tip().block_height();
        let target_height = TargetHeight::from(tip + 1);

        let mut account_balances = self
            .ufvks
            .keys()
            .map(|id| (*id, AccountBalance::ZERO))
            .collect::<HashMap<AccountId, AccountBalance>>();

        for (note_id, output) in &self.ironwood_notes {
            if self.ironwood_note_is_spent(note_id, target_height) {
                continue;
            }
            let value = Zatoshis::from_u64(output.note().0.value().inner())
                .expect("Ironwood note values are within valid ZEC bounds by consensus");
            self.add_note_to_balance(
                &mut account_balances,
                *output.account_id(),
                note_id,
                output.is_change() || output.recipient_key_scope() == Some(Scope::Internal),
                value,
                ShieldedPool::Ironwood,
                target_height,
                self.confirmations_until_spendable(
                    note_id,
                    output,
                    target_height,
                    confirmations_policy,
                ),
            )?;
        }

        let scanned = u64::from((tip - self.birthday.height()) + 1);
        let progress = Progress::new(Ratio::new(scanned, scanned), Some(Ratio::new(0, 0)));

        let summary = WalletSummary::new(account_balances, tip, tip, progress, 0, 0, 0);
        Ok(Some(summary))
    }

    fn chain_height(&self) -> Result<Option<BlockHeight>, Self::Error> {
        Ok(Some(self.tip().block_height()))
    }

    fn get_block_hash(&self, block_height: BlockHeight) -> Result<Option<BlockHash>, Self::Error> {
        Ok(self.blocks.get(&block_height).map(|m| m.block_hash()))
    }

    fn block_metadata(&self, height: BlockHeight) -> Result<Option<BlockMetadata>, Self::Error> {
        Ok(self.blocks.get(&height).cloned())
    }

    fn block_fully_scanned(&self) -> Result<Option<BlockMetadata>, Self::Error> {
        Ok(self.blocks.last_key_value().map(|(_, metadata)| *metadata))
    }

    fn get_max_height_hash(&self) -> Result<Option<(BlockHeight, BlockHash)>, Self::Error> {
        Ok(self
            .blocks
            .last_key_value()
            .map(|(height, metadata)| (*height, metadata.block_hash())))
    }

    fn block_max_scanned(&self) -> Result<Option<BlockMetadata>, Self::Error> {
        self.block_fully_scanned()
    }

    fn suggest_scan_ranges(&self) -> Result<Vec<ScanRange>, Self::Error> {
        Ok(Vec::new())
    }

    fn get_target_and_anchor_heights(
        &self,
        min_confirmations: NonZeroU32,
    ) -> Result<Option<(TargetHeight, BlockHeight)>, Self::Error> {
        if self.blocks.is_empty() {
            return Ok(None);
        }
        let target = self.tip().block_height() + 1;
        let depth = target - u32::from(min_confirmations);
        let anchored = self.anchor_computable(ShieldedPool::Sapling, depth)?
            && self.anchor_computable(ShieldedPool::Ironwood, depth)?;
        Ok(anchored.then_some((TargetHeight::from(target), depth)))
    }

    fn get_tx_height(&self, txid: TxId) -> Result<Option<BlockHeight>, Self::Error> {
        Ok(match self.transaction_statuses.get(&txid) {
            Some(TransactionStatus::Mined(height)) => Some(*height),
            _ => None,
        })
    }

    fn get_unified_full_viewing_keys(
        &self,
    ) -> Result<HashMap<Self::AccountId, UnifiedFullViewingKey>, Self::Error> {
        Ok(self
            .ufvks
            .iter()
            .map(|(id, ufvk)| (*id, ufvk.clone()))
            .collect())
    }

    fn get_memo(&self, note_id: NoteId) -> Result<Option<Memo>, Self::Error> {
        Ok(self.memos.get(&note_id).cloned())
    }

    fn get_transaction(&self, txid: TxId) -> Result<Option<Transaction>, Self::Error> {
        Ok(self.transactions.get(&txid).cloned())
    }

    fn get_sapling_nullifiers(
        &self,
        _query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, SaplingNullifier)>, Self::Error> {
        Ok(Vec::new())
    }

    fn get_orchard_nullifiers(
        &self,
        _query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, OrchardNullifier)>, Self::Error> {
        Ok(Vec::new())
    }

    fn get_ironwood_nullifiers(
        &self,
        query: NullifierQuery,
    ) -> Result<Vec<(Self::AccountId, OrchardNullifier)>, Self::Error> {
        Ok(self
            .ironwood_nullifiers
            .iter()
            .filter_map(|(nf, note_id)| {
                let note = self.ironwood_notes.get(note_id)?;
                match query {
                    NullifierQuery::All => Some((*note.account_id(), *nf)),
                    NullifierQuery::Unspent => {
                        let confirmed = self
                            .ironwood_note_spends
                            .get(note_id)
                            .and_then(|txid| self.transaction_statuses.get(txid))
                            .is_some_and(|s| matches!(s, TransactionStatus::Mined(_)));
                        (!confirmed).then_some((*note.account_id(), *nf))
                    }
                }
            })
            .collect())
    }

    fn transaction_data_requests(&self) -> Result<Vec<TransactionDataRequest>, Self::Error> {
        Ok(Vec::new())
    }

    fn get_received_outputs(
        &self,
        txid: TxId,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        _spend_purpose: SpendPurpose,
    ) -> Result<Vec<ReceivedTransactionOutput>, Self::Error> {
        let mut outputs = Vec::new();
        for (note_id, output) in &self.ironwood_notes {
            if note_id.txid() != &txid {
                continue;
            }
            let value = Zatoshis::from_u64(output.note().0.value().inner())
                .expect("Ironwood note values are within valid ZEC bounds by consensus");
            outputs.push(ReceivedTransactionOutput::from_parts(
                PoolType::Shielded(ShieldedPool::Ironwood),
                usize::from(note_id.output_index()),
                value,
                self.confirmations_until_spendable(
                    note_id,
                    output,
                    target_height,
                    confirmations_policy,
                ),
            ));
        }
        Ok(outputs)
    }
}

impl<P: consensus::Parameters> Wallet<P> {
    pub fn unspent_ironwood_notes(
        &self,
        account: AccountId,
        tip: TargetHeight,
    ) -> Vec<ReceivedNote<NoteId, OrchardNote>> {
        self.ironwood_notes
            .iter()
            .filter(move |(_, output)| *output.account_id() == account)
            .filter(|(note_id, _)| {
                !self.ironwood_note_is_spent(note_id, tip)
                    && self.lock_admits(
                        &OutputRef::from(**note_id),
                        tip,
                        LockFilter::Policy(&LockedInputPolicy::default()),
                    )
            })
            .filter_map(|(note_id, _)| self.ironwood_received_note(*note_id))
            .collect()
    }

    pub(crate) fn unspent_ironwood_note(
        &self,
        account: AccountId,
        note_id: NoteId,
        tip: TargetHeight,
    ) -> Option<ReceivedNote<NoteId, OrchardNote>> {
        let output = self.ironwood_notes.get(&note_id)?;
        (*output.account_id() == account
            && !self.ironwood_note_is_spent(&note_id, tip)
            && self.lock_admits(
                &OutputRef::from(note_id),
                tip,
                LockFilter::Policy(&LockedInputPolicy::default()),
            ))
        .then(|| self.ironwood_received_note(note_id))
        .flatten()
    }

    pub fn unspent_ironwood_note_by_nullifier(
        &self,
        account: AccountId,
        nullifier: OrchardNullifier,
        tip: TargetHeight,
    ) -> Option<ReceivedNote<NoteId, OrchardNote>> {
        let note_id = *self.ironwood_nullifiers.get(&nullifier)?;
        self.unspent_ironwood_note(account, note_id, tip)
    }
}
