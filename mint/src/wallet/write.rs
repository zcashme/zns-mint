use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::ops::Range;
use std::time::SystemTime;

use incrementalmerkletree::{Hashable, Marking, Position, Retention};
use secrecy::SecretVec;
use shardtree::error::ShardTreeError;
use shardtree::store::memory::MemoryShardStore;
use shardtree::store::ShardStore;
use shardtree::ShardTree;
use transparent::address::TransparentAddress;
use transparent::bundle::pq::bonsai;
use transparent::bundle::OutPoint;
use zcash_address::unified::PqP2shReceiver;
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::data_api::error::RewindError;
use zcash_client_backend::data_api::locking::{LockError, LockOwner, OutputLockStore};
use zcash_client_backend::data_api::scanning::ScanPriority;
use zcash_client_backend::data_api::{
    AccountBirthday, AccountPurpose, BlockMetadata, DecryptedTransaction, PutBlocksError,
    ScannedBlock, ScannedBundles, SentTransaction, SentTransactionOutput, TransactionExpiry,
    TransactionStatus, TransactionsInvolvingAddress, WalletWrite,
};
use zcash_client_backend::scanning::ScanError;
use zcash_client_backend::wallet::{
    NoteId, OutputRef, Recipient, TransparentAddressMetadata, WalletTransparentOutput,
};
use zcash_keys::address::{TransparentReceiver, UnifiedAddress};
use zcash_keys::keys::transparent::pq::PqKeyIndex;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::Memo;
use zcash_protocol::{PoolType, ShieldedPool};
use zip32::{AccountId, DiversifierIndex};

use super::read::WalletError;
use super::{TreeError, Wallet};

impl<P: Parameters> Wallet<P> {
    fn output_account(&self, output: &OutputRef) -> Option<AccountId> {
        match output.pool() {
            PoolType::Shielded(ShieldedPool::Ironwood) => {
                let index = u16::try_from(output.output_index()).ok()?;
                self.ironwood_notes
                    .get(&NoteId::new(*output.txid(), ShieldedPool::Ironwood, index))
                    .map(|note| *note.account_id())
            }
            PoolType::TRANSPARENT
            | PoolType::Shielded(ShieldedPool::Sapling)
            | PoolType::Shielded(ShieldedPool::Orchard) => None,
        }
    }

    fn is_foreign_lock_active(&self, output: &OutputRef, owner: LockOwner) -> bool {
        match self.locks.get(output) {
            Some((existing_owner, expiry)) if *existing_owner != owner => {
                *expiry > self.tip().block_height()
            }
            _ => false,
        }
    }

    fn lower_account_birthdays(
        &mut self,
        reset_account_birthdays: &HashSet<AccountId>,
        new_birthday: BlockHeight,
    ) {
        for account in reset_account_birthdays {
            if let Some(birthday) = self.account_birthdays.get_mut(account) {
                if new_birthday < *birthday {
                    *birthday = new_birthday;
                }
            }
        }
    }

    pub fn retained_floor(&self) -> Option<BlockHeight> {
        let floors = [
            super::from_infallible(self.sapling_tree.store().min_checkpoint_id()),
            super::from_infallible(self.orchard_tree.store().min_checkpoint_id()),
            super::from_infallible(self.ironwood_tree.store().min_checkpoint_id()),
        ];
        if floors.iter().any(Option::is_none) {
            None
        } else {
            floors.into_iter().flatten().max()
        }
    }

    fn common_truncation_height(&self, max_height: BlockHeight) -> Option<BlockHeight> {
        self.blocks
            .range(..=max_height)
            .next_back()
            .map(|(height, _)| *height)
    }

    fn try_truncate_trees_to(&mut self, height: BlockHeight) -> Result<bool, WalletError> {
        let present = [
            super::from_infallible(self.sapling_tree.store().get_checkpoint(&height)).is_some(),
            super::from_infallible(self.orchard_tree.store().get_checkpoint(&height)).is_some(),
            super::from_infallible(self.ironwood_tree.store().get_checkpoint(&height)).is_some(),
        ];
        if present.iter().any(|have| !have) {
            return Ok(false);
        }

        let mut sapling = clone_shard_tree(&self.sapling_tree)?;
        let mut orchard = clone_shard_tree(&self.orchard_tree)?;
        let mut ironwood = clone_shard_tree(&self.ironwood_tree)?;
        if !sapling
            .truncate_to_checkpoint(&height)
            .map_err(WalletError::CommitmentTree)?
            || !orchard
                .truncate_to_checkpoint(&height)
                .map_err(WalletError::CommitmentTree)?
            || !ironwood
                .truncate_to_checkpoint(&height)
                .map_err(WalletError::CommitmentTree)?
        {
            return Ok(false);
        }
        self.sapling_tree = sapling;
        self.orchard_tree = orchard;
        self.ironwood_tree = ironwood;
        Ok(true)
    }

    fn drop_applied_above(&mut self, height: BlockHeight) {
        let orphaned: HashSet<TxId> = self
            .transaction_statuses
            .iter()
            .filter_map(|(txid, status)| match status {
                TransactionStatus::Mined(mined) if *mined > height => Some(*txid),
                _ => None,
            })
            .collect();

        self.ironwood_notes
            .retain(|note_id, _| !orphaned.contains(note_id.txid()));
        self.ironwood_nullifiers
            .retain(|_, note_id| !orphaned.contains(note_id.txid()));
        self.memos
            .retain(|note_id, _| !orphaned.contains(note_id.txid()));
        self.transaction_indices
            .retain(|txid, _| !orphaned.contains(txid));
        self.sent_outputs
            .retain(|txid, _| self.transactions.contains_key(txid) || !orphaned.contains(txid));

        let scanned_only_spends: HashSet<TxId> = orphaned
            .iter()
            .filter(|txid| !self.transactions.contains_key(*txid))
            .copied()
            .collect();
        self.ironwood_note_spends.retain(|note_id, spend_txid| {
            self.ironwood_notes.contains_key(note_id) && !scanned_only_spends.contains(spend_txid)
        });

        for status in self.transaction_statuses.values_mut() {
            if let TransactionStatus::Mined(mined) = *status {
                if mined > height {
                    *status = TransactionStatus::NotInMainChain;
                }
            }
        }

        self.blocks.retain(|h, _| *h <= height);

        let stale_locks: Vec<_> = self
            .locks
            .keys()
            .copied()
            .filter(|output| self.output_account(output).is_none())
            .collect();
        for output in stale_locks {
            self.locks.remove(&output);
        }
    }

    fn truncate_to_origin(&mut self, max_height: BlockHeight) -> Result<BlockHeight, WalletError> {
        let origin = self.birthday.prior_chain_state().block_height();
        if max_height >= origin && self.try_truncate_trees_to(origin)? {
            self.drop_applied_above(origin);
            return Ok(origin);
        }
        Err(WalletError::TruncationTargetUnavailable(max_height))
    }
}

impl<P: Parameters> OutputLockStore for Wallet<P> {
    type Error = WalletError;
    type AccountId = AccountId;

    fn lock_outputs(
        &mut self,
        outputs: &[OutputRef],
        owner: LockOwner,
        lock_expiry_height: BlockHeight,
    ) -> Result<usize, LockError<Self::Error>> {
        for output in outputs {
            if self.output_account(output).is_none() || self.is_foreign_lock_active(output, owner) {
                return Err(LockError::LockFailure(*output));
            }
        }

        for output in outputs {
            self.locks.insert(*output, (owner, lock_expiry_height));
        }
        Ok(outputs.len())
    }

    fn unlock_output(&mut self, output: &OutputRef, owner: LockOwner) -> Result<bool, Self::Error> {
        match self.locks.get(output) {
            Some((existing_owner, _)) if *existing_owner == owner => {
                self.locks.remove(output);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn clear_locked_outputs(&mut self, account: Self::AccountId) -> Result<usize, Self::Error> {
        let outputs = self
            .locks
            .keys()
            .copied()
            .filter(|output| self.output_account(output) == Some(account))
            .collect::<Vec<_>>();
        let count = outputs.len();
        for output in outputs {
            self.locks.remove(&output);
        }
        Ok(count)
    }

    fn get_locked_outputs(&self, account: Self::AccountId) -> Result<Vec<OutputRef>, Self::Error> {
        let target = self.tip().block_height() + 1;
        Ok(self
            .locks
            .iter()
            .filter(|(output, (_, expiry))| {
                self.output_account(output) == Some(account) && *expiry >= target
            })
            .map(|(output, _)| *output)
            .collect())
    }
}

pub(super) fn clone_shard_tree<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
) -> Result<ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>, TreeError>
where
    H: Hashable + Clone + PartialEq,
{
    let src = tree.store();
    let mut dst = MemoryShardStore::empty();

    for root in src.get_shard_roots().map_err(ShardTreeError::Storage)? {
        if let Some(shard) = src.get_shard(root).map_err(ShardTreeError::Storage)? {
            dst.put_shard(shard).map_err(ShardTreeError::Storage)?;
        }
    }

    dst.put_cap(src.get_cap().map_err(ShardTreeError::Storage)?)
        .map_err(ShardTreeError::Storage)?;

    let checkpoint_count = src.checkpoint_count().map_err(ShardTreeError::Storage)?;
    src.for_each_checkpoint(checkpoint_count, |id, checkpoint| {
        dst.add_checkpoint(*id, checkpoint.clone())
    })
    .map_err(ShardTreeError::Storage)?;

    for id in src
        .retained_checkpoints()
        .map_err(ShardTreeError::Storage)?
    {
        dst.add_retained_checkpoint(id)
            .map_err(ShardTreeError::Storage)?;
    }

    Ok(ShardTree::new(dst, tree.max_checkpoints()))
}

fn ensure_block_checkpoint<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    height: BlockHeight,
) -> Result<(), WalletError>
where
    MemoryShardStore<H, BlockHeight>:
        ShardStore<H = H, CheckpointId = BlockHeight, Error = Infallible>,
    H: Hashable + PartialEq + Clone,
{
    if tree.store().get_checkpoint(&height)?.is_none() {
        let added = tree
            .checkpoint(height)
            .map_err(WalletError::CommitmentTree)?;
        if !added {
            let prev_height = tree
                .store()
                .max_checkpoint_id()?
                .expect("a tree refuses a checkpoint only at or below its newest one");
            return Err(WalletError::ChainDiscontinuity(
                ScanError::BlockHeightDiscontinuity {
                    prev_height,
                    new_height: height,
                },
            ));
        }
    }
    Ok(())
}

fn append_block_commitments<H, Nf, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    bundles: &ScannedBundles<H, Nf>,
    pool: ShieldedPool,
    height: BlockHeight,
) -> Result<(), WalletError>
where
    MemoryShardStore<H, BlockHeight>:
        ShardStore<H = H, CheckpointId = BlockHeight, Error = Infallible>,
    H: Hashable + PartialEq + Clone,
{
    for (commitment, retention) in bundles.commitments() {
        tree.append(commitment.clone(), *retention)?;
    }

    let expected = bundles
        .final_tree_size()
        .checked_sub(1)
        .map(|size| Position::from(u64::from(size)));
    let last = tree.max_leaf_position(None)?;
    if last != expected {
        let computed = last.map_or(0, |position| u64::from(position) + 1);
        return Err(WalletError::ChainDiscontinuity(
            ScanError::TreeSizeMismatch {
                protocol: pool,
                at_height: height,
                given: bundles.final_tree_size(),
                computed: u32::try_from(computed).unwrap_or(u32::MAX),
            },
        ));
    }

    ensure_block_checkpoint(tree, height)
}

impl<P: Parameters + Clone> WalletWrite for Wallet<P> {
    type UtxoRef = OutPoint;

    fn queue_rescan(&mut self, _range: Range<BlockHeight>) -> Result<(), WalletError> {
        Err(WalletError::RescanUnsupported)
    }

    fn create_account(
        &mut self,
        _account_name: &str,
        _seed: &SecretVec<u8>,
        _birthday: &AccountBirthday,
        _key_source: Option<&str>,
    ) -> Result<(AccountId, UnifiedSpendingKey), WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn import_account_hd(
        &mut self,
        _account_name: &str,
        _seed: &SecretVec<u8>,
        _account_index: AccountId,
        _birthday: &AccountBirthday,
        _key_source: Option<&str>,
    ) -> Result<(Self::Account, UnifiedSpendingKey), WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn import_account_ufvk(
        &mut self,
        _account_name: &str,
        _unified_key: &UnifiedFullViewingKey,
        _birthday: &AccountBirthday,
        _purpose: AccountPurpose,
        _key_source: Option<&str>,
    ) -> Result<Self::Account, WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn delete_account(&mut self, _account: AccountId) -> Result<(), WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn set_account_name(&mut self, _account: AccountId, _name: &str) -> Result<(), WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn get_next_available_address(
        &mut self,
        _account: AccountId,
        _request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn get_address_for_index(
        &mut self,
        _account: AccountId,
        _diversifier_index: DiversifierIndex,
        _request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn update_chain_tip(&mut self, tip_height: BlockHeight) -> Result<(), WalletError> {
        self.zebra_tip = Some(tip_height);
        Ok(())
    }

    fn prune_scan_queue_below(
        &mut self,
        _height: BlockHeight,
        _retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, WalletError> {
        Ok(0)
    }

    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<AccountId>>,
    ) -> Result<(), PutBlocksError<WalletError>> {
        self.put_blocks_after(&super::block_metadata(from_state), blocks)
            .map_err(|error| match error {
                WalletError::ChainDiscontinuity(scan) => PutBlocksError::Continuity(scan),
                error => PutBlocksError::Wallet(error),
            })
    }

    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<AccountId>,
    ) -> Result<Self::UtxoRef, WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn store_decrypted_tx(
        &mut self,
        received_tx: DecryptedTransaction<Transaction, AccountId>,
    ) -> Result<(), WalletError> {
        let tx = received_tx.tx();
        let txid = tx.txid();
        self.transactions.insert(txid, tx.clone());

        match received_tx.mined_height() {
            Some(height) => {
                self.transaction_statuses
                    .insert(txid, TransactionStatus::Mined(height));
            }
            None => {
                self.transaction_statuses
                    .entry(txid)
                    .or_insert(TransactionStatus::NotInMainChain);
            }
        }

        for output in received_tx.ironwood_outputs() {
            if let Ok(memo) = Memo::from_bytes(output.memo().as_slice()) {
                self.memos.insert(
                    NoteId::new(
                        txid,
                        ShieldedPool::Ironwood,
                        u16::try_from(output.index()).expect("Ironwood action index fits in u16"),
                    ),
                    memo,
                );
            }
        }
        Ok(())
    }

    fn set_tx_trust(&mut self, txid: TxId, trusted: bool) -> Result<(), WalletError> {
        if trusted {
            self.trusted_transactions.insert(txid);
        } else {
            self.trusted_transactions.remove(&txid);
        }
        Ok(())
    }

    fn store_transactions_to_be_sent(
        &mut self,
        transactions: &[SentTransaction<AccountId>],
    ) -> Result<(), WalletError> {
        for sent in transactions {
            let tx = sent.tx();
            let txid = tx.txid();
            self.transactions.insert(txid, tx.clone());
            self.transaction_statuses
                .entry(txid)
                .or_insert(TransactionStatus::NotInMainChain);
            self.sent_outputs.insert(
                txid,
                sent.outputs()
                    .iter()
                    .map(|o| {
                        SentTransactionOutput::from_parts(
                            o.output_index(),
                            o.recipient().clone(),
                            o.value(),
                            o.memo().cloned(),
                        )
                    })
                    .collect(),
            );
            for output in sent.outputs() {
                let pool = match output.recipient() {
                    Recipient::External {
                        output_pool: PoolType::Shielded(pool),
                        ..
                    } => *pool,
                    Recipient::InternalShielded { note, .. } => note.pool(),
                    _ => continue,
                };
                let Ok(index) = u16::try_from(output.output_index()) else {
                    continue;
                };
                if let Some(bytes) = output.memo() {
                    if let Ok(memo) = Memo::from_bytes(bytes.as_array()) {
                        self.memos.insert(NoteId::new(txid, pool, index), memo);
                    }
                }
            }

            if let Some(bundle) = tx.ironwood_bundle() {
                for action in bundle.actions() {
                    if let Some(note_id) = self.ironwood_nullifiers.get(action.nullifier()) {
                        self.ironwood_note_spends.insert(*note_id, txid);
                        self.locks.remove(&OutputRef::from(*note_id));
                    }
                }
            }
        }
        Ok(())
    }

    fn truncate_to_height(&mut self, max_height: BlockHeight) -> Result<BlockHeight, WalletError> {
        let Some(target) = self.common_truncation_height(max_height) else {
            if self.blocks.is_empty() {
                return Ok(max_height);
            }

            return self.truncate_to_origin(max_height);
        };

        if !self.try_truncate_trees_to(target)? {
            return Err(WalletError::TruncationTargetUnavailable(target));
        }

        self.drop_applied_above(target);
        Ok(target)
    }

    fn truncate_to_chain_state(&mut self, chain_state: ChainState) -> Result<(), WalletError> {
        let height = chain_state.block_height();
        match self.blocks.get(&height) {
            Some(metadata) if metadata.block_hash() == chain_state.block_hash() => {}
            Some(metadata) => {
                return Err(WalletError::ChainDiscontinuity(
                    ScanError::BlockHashMismatch {
                        at_height: height,
                        stored: metadata.block_hash(),
                        scanned: chain_state.block_hash(),
                    },
                ))
            }
            None => {}
        }

        if self.blocks.is_empty() || self.tip().block_height() <= height {
            self.update_chain_tip(height)?;
            return Ok(());
        }

        let retention = Retention::Checkpoint {
            id: height,
            marking: Marking::None,
        };
        let mut sapling = clone_shard_tree(&self.sapling_tree)?;
        let mut orchard = clone_shard_tree(&self.orchard_tree)?;
        let mut ironwood = clone_shard_tree(&self.ironwood_tree)?;

        sapling
            .store_mut()
            .truncate_checkpoints_retaining(&height)?;
        orchard
            .store_mut()
            .truncate_checkpoints_retaining(&height)?;
        ironwood
            .store_mut()
            .truncate_checkpoints_retaining(&height)?;
        sapling.insert_frontier(chain_state.final_sapling_tree().clone(), retention)?;
        orchard.insert_frontier(chain_state.final_orchard_tree().clone(), retention)?;
        ironwood.insert_frontier(chain_state.final_ironwood_tree().clone(), retention)?;
        if !sapling.truncate_to_checkpoint(&height)?
            || !orchard.truncate_to_checkpoint(&height)?
            || !ironwood.truncate_to_checkpoint(&height)?
        {
            return Err(WalletError::TruncationTargetUnavailable(height));
        }

        self.sapling_tree = sapling;
        self.orchard_tree = orchard;
        self.ironwood_tree = ironwood;
        self.drop_applied_above(height);
        if self.blocks.is_empty() {
            self.birthday = AccountBirthday::from_parts(chain_state, None);
        }
        self.update_chain_tip(height)?;
        Ok(())
    }

    fn rewind_to_chain_state(
        &mut self,
        chain_state: ChainState,
        reset_account_birthdays: HashSet<AccountId>,
    ) -> Result<(), RewindError<AccountId, WalletError>> {
        for account in &reset_account_birthdays {
            if !self.ufvks.contains_key(account) {
                return Err(RewindError::DataSource(WalletError::AccountUnknown(
                    *account,
                )));
            }
        }

        let new_birthday = chain_state.block_height() + 1;

        if reset_account_birthdays.is_empty()
            && !self.account_birthdays.is_empty()
            && self
                .account_birthdays
                .values()
                .all(|&birthday| birthday > new_birthday)
        {
            return Err(RewindError::RewindBeyondBirthdays(
                self.account_birthdays
                    .iter()
                    .map(|(account, birthday)| (*account, *birthday))
                    .collect::<HashMap<_, _>>(),
            ));
        }

        let rewind_target = chain_state.block_height();

        if self.tip().block_height() <= rewind_target {
            self.lower_account_birthdays(&reset_account_birthdays, new_birthday);
            return Ok(());
        }

        let Some(floor) = self.retained_floor() else {
            self.lower_account_birthdays(&reset_account_birthdays, new_birthday);
            return Ok(());
        };
        let data_height = rewind_target.max(floor);

        if !self
            .try_truncate_trees_to(data_height)
            .map_err(RewindError::DataSource)?
        {
            return Err(RewindError::DataSource(
                WalletError::TruncationTargetUnavailable(data_height),
            ));
        }
        self.drop_applied_above(data_height);

        self.lower_account_birthdays(&reset_account_birthdays, new_birthday);
        Ok(())
    }

    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        _account_id: AccountId,
        n: usize,
        _expiry: TransactionExpiry,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, WalletError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        Err(WalletError::FixedAccountsOnly)
    }

    fn reserve_next_n_internal_addresses(
        &mut self,
        _account_id: AccountId,
        n: usize,
        _expiry: TransactionExpiry,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, WalletError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        Err(WalletError::FixedAccountsOnly)
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: TransactionStatus,
    ) -> Result<(), WalletError> {
        self.transaction_statuses.insert(txid, status);
        Ok(())
    }

    fn schedule_next_check(
        &mut self,
        _address: &TransparentReceiver,
        _offset_seconds: u32,
    ) -> Result<Option<SystemTime>, WalletError> {
        Ok(None)
    }

    fn mark_transparent_addresses_exposed(
        &mut self,
        exposures: &[(TransparentReceiver, BlockHeight)],
    ) -> Result<(), WalletError> {
        if exposures.is_empty() {
            Ok(())
        } else {
            Err(WalletError::FixedAccountsOnly)
        }
    }

    fn store_pq_p2sh_receivers(
        &mut self,
        _account_id: AccountId,
        _start: PqKeyIndex,
        receivers: &[PqP2shReceiver],
    ) -> Result<(), WalletError> {
        if receivers.is_empty() {
            Ok(())
        } else {
            Err(WalletError::FixedAccountsOnly)
        }
    }

    fn register_pq_spending_key(
        &mut self,
        _account: AccountId,
        _index: PqKeyIndex,
        _public_key: bonsai::PublicKey,
        _mode: bonsai::KeyMode,
    ) -> Result<(), WalletError> {
        Err(WalletError::FixedAccountsOnly)
    }

    fn notify_address_checked(
        &mut self,
        _request: TransactionsInvolvingAddress,
        _as_of_height: BlockHeight,
    ) -> Result<(), WalletError> {
        Ok(())
    }
}

impl<P: Parameters> Wallet<P> {
    pub(crate) fn put_blocks_after(
        &mut self,
        from_tip: &BlockMetadata,
        blocks: Vec<ScannedBlock<AccountId>>,
    ) -> Result<(), WalletError> {
        let Some(first) = blocks.first() else {
            return Ok(());
        };

        let discontinuity = |prev_height, new_height| {
            WalletError::ChainDiscontinuity(ScanError::BlockHeightDiscontinuity {
                prev_height,
                new_height,
            })
        };
        let hash_mismatch = |at_height, stored, scanned| {
            WalletError::ChainDiscontinuity(ScanError::BlockHashMismatch {
                at_height,
                stored,
                scanned,
            })
        };
        if from_tip.block_height() + 1 != first.height() {
            return Err(discontinuity(from_tip.block_height(), first.height()));
        }
        for pair in blocks.windows(2) {
            if pair[0].height() + 1 != pair[1].height() {
                return Err(discontinuity(pair[0].height(), pair[1].height()));
            }
        }
        match self.blocks.last_key_value() {
            Some((&applied_tip, metadata)) if applied_tip == from_tip.block_height() => {
                if metadata.block_hash() != from_tip.block_hash() {
                    return Err(hash_mismatch(
                        applied_tip,
                        metadata.block_hash(),
                        from_tip.block_hash(),
                    ));
                }
            }
            Some((&applied_tip, _)) => return Err(discontinuity(applied_tip, first.height())),
            None => {
                let prior = self.birthday.prior_chain_state();
                if from_tip.block_height() != prior.block_height() {
                    return Err(discontinuity(prior.block_height(), first.height()));
                }
                if from_tip.block_hash() != prior.block_hash() {
                    return Err(hash_mismatch(
                        prior.block_height(),
                        prior.block_hash(),
                        from_tip.block_hash(),
                    ));
                }
            }
        }

        for block in &blocks {
            for wtx in block.transactions() {
                if !wtx.orchard_outputs().is_empty() {
                    return Err(WalletError::UnexpectedOrchardReceive);
                }
            }
        }

        let mut sapling_tree = clone_shard_tree(&self.sapling_tree)?;
        let mut orchard_tree = clone_shard_tree(&self.orchard_tree)?;
        let mut ironwood_tree = clone_shard_tree(&self.ironwood_tree)?;
        for block in &blocks {
            let height = block.height();
            append_block_commitments(
                &mut sapling_tree,
                block.sapling(),
                ShieldedPool::Sapling,
                height,
            )?;
            append_block_commitments(
                &mut orchard_tree,
                block.orchard(),
                ShieldedPool::Orchard,
                height,
            )?;
            append_block_commitments(
                &mut ironwood_tree,
                block.ironwood(),
                ShieldedPool::Ironwood,
                height,
            )?;
        }
        self.sapling_tree = sapling_tree;
        self.orchard_tree = orchard_tree;
        self.ironwood_tree = ironwood_tree;

        for block in blocks {
            let height = block.height();

            for wtx in block.transactions() {
                let txid = wtx.txid();
                self.transaction_statuses
                    .insert(txid, TransactionStatus::Mined(height));
                self.transaction_indices.insert(txid, wtx.block_index());

                for output in wtx.ironwood_outputs() {
                    let note_id = NoteId::new(
                        txid,
                        ShieldedPool::Ironwood,
                        u16::try_from(output.index()).expect("Ironwood action index fits in u16"),
                    );
                    self.ironwood_notes.insert(note_id, output.clone());
                    if let Some(nf) = output.nf() {
                        self.ironwood_nullifiers.insert(*nf, note_id);
                    }
                }
            }

            for wtx in block.transactions() {
                let txid = wtx.txid();
                for spend in wtx.ironwood_spends() {
                    if let Some(note_id) = self.ironwood_nullifiers.get(spend.nf()) {
                        self.ironwood_note_spends.insert(*note_id, txid);
                    }
                }
            }

            self.blocks.insert(height, block.to_block_metadata());
        }

        if let Some((&applied, _)) = self.blocks.last_key_value() {
            self.update_chain_tip(applied)?;
        }
        Ok(())
    }
}
