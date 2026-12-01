//! Upstream write-side wallet operations: [`OutputLockStore`] and
//! [`WalletWrite`].

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::time::SystemTime;

use incrementalmerkletree::{Hashable, Marking, Position, Retention};
use secrecy::SecretVec;
use shardtree::store::memory::MemoryShardStore;
use shardtree::store::ShardStore;
use shardtree::ShardTree;
use transparent::bundle::OutPoint;
use zcash_client_backend::data_api::{
    chain::ChainState,
    error::RewindError,
    locking::{LockError, LockOwner, OutputLockStore},
    scanning::ScanPriority,
    AccountBirthday, AccountPurpose, BlockMetadata, DecryptedTransaction, ScannedBlock,
    ScannedBundles, SentTransaction, SentTransactionOutput, TransactionStatus,
    TransactionsInvolvingAddress, WalletWrite,
};
use zcash_client_backend::wallet::{NoteId, OutputRef, Recipient, WalletTransparentOutput};
use zcash_keys::address::UnifiedAddress;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey};
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::Memo;
use zcash_protocol::{PoolType, ShieldedPool};
use zip32::{AccountId, DiversifierIndex};

use super::{read::WalletError, TreeError, Wallet};

impl<P: Parameters> Wallet<P> {
    /// Returns the account that owns a wallet output, if the reference
    /// names a currently retained Sapling or Ironwood note.
    fn output_account(&self, output: &OutputRef) -> Option<AccountId> {
        match output.pool() {
            PoolType::Shielded(ShieldedPool::Sapling) => {
                let index = u16::try_from(output.output_index()).ok()?;
                self.sapling_notes
                    .get(&NoteId::new(*output.txid(), ShieldedPool::Sapling, index))
                    .map(|note| *note.account_id())
            }
            PoolType::Shielded(ShieldedPool::Ironwood) => {
                let index = u16::try_from(output.output_index()).ok()?;
                self.ironwood_notes
                    .get(&NoteId::new(*output.txid(), ShieldedPool::Ironwood, index))
                    .map(|note| *note.account_id())
            }
            // The wallet owns no transparent output, ever: the mint never
            // receives, stores, or spends transparent money.
            PoolType::TRANSPARENT => None,
            // Ordinary Orchard deliberately has no received-note table;
            // `put_blocks_after` rejects decryptable Orchard outputs.
            PoolType::Shielded(ShieldedPool::Orchard) => None,
        }
    }

    /// True when a foreign lock outlives the wallet's position.
    fn is_foreign_lock_active(&self, output: &OutputRef, owner: LockOwner) -> bool {
        match self.locks.get(output) {
            Some((existing_owner, expiry)) if *existing_owner != owner => {
                *expiry > self.tip().block_height()
            }
            _ => false,
        }
    }

    /// Lowers birthday metadata for acknowledged accounts when `new_birthday`
    /// is strictly below the current value. Birthdays are never raised.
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

    /// The deepest height all three trees can truncate to: the max of their
    /// floors. `None` if any tree holds no checkpoint.
    fn retained_floor(&self) -> Option<BlockHeight> {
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

    /// The deepest applied block at or below `max_height`.
    ///
    /// `None` when every applied block sits above `max_height`. The boot
    /// origin is a checkpoint, not an applied block, so it is not here.
    fn common_truncation_height(&self, max_height: BlockHeight) -> Option<BlockHeight> {
        self.blocks
            .range(..=max_height)
            .next_back()
            .map(|(height, _)| *height)
    }

    /// Whether every tree can truncate to `height` as a retained checkpoint.
    ///
    /// Truncation is applied to cloned trees first; the wallet's trees are
    /// replaced only when all three succeed, so a failure leaves them unchanged.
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

    /// Drops applied blocks above `height` and removes effects that belonged
    /// only to the abandoned branch.
    ///
    /// Received notes created above `height` are deleted, along with their
    /// nullifiers, memos, indexes, and locks. Scanned-only spends of
    /// surviving notes are cleared so the note is selectable again; a
    /// locally built spend keeps its raw transaction, sent outputs, and
    /// trust mark, and stays blocked until expiry.
    fn drop_applied_above(&mut self, height: BlockHeight) {
        let orphaned: HashSet<TxId> = self
            .transaction_statuses
            .iter()
            .filter_map(|(txid, status)| match status {
                TransactionStatus::Mined(mined) if *mined > height => Some(*txid),
                _ => None,
            })
            .collect();

        self.sapling_notes
            .retain(|note_id, _| !orphaned.contains(note_id.txid()));
        self.ironwood_notes
            .retain(|note_id, _| !orphaned.contains(note_id.txid()));
        self.sapling_nullifiers
            .retain(|_, note_id| !orphaned.contains(note_id.txid()));
        self.ironwood_nullifiers
            .retain(|_, note_id| !orphaned.contains(note_id.txid()));
        self.memos
            .retain(|note_id, _| !orphaned.contains(note_id.txid()));
        self.transaction_indices
            .retain(|txid, _| !orphaned.contains(txid));
        // Sent rows exist for locally built transactions. A scanned
        // transaction has none; drop a stray row with the orphaned txid.
        self.sent_outputs
            .retain(|txid, _| self.transactions.contains_key(txid) || !orphaned.contains(txid));

        // Scanned-only spends have no raw transaction; after un-mining they
        // would block forever. Locally built spends remain until expiry.
        let scanned_only_spends: HashSet<TxId> = orphaned
            .iter()
            .filter(|txid| !self.transactions.contains_key(*txid))
            .copied()
            .collect();
        self.sapling_note_spends.retain(|note_id, spend_txid| {
            self.sapling_notes.contains_key(note_id) && !scanned_only_spends.contains(spend_txid)
        });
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

        // A lock whose note was deleted can no longer be acquired or listed.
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

    /// Rewinds to the boot-origin checkpoint when `max_height` reaches it
    /// and the checkpoint is still retained. A pruned origin, or a request
    /// below the origin, is [`WalletError::TruncationTargetUnavailable`].
    fn truncate_to_origin(&mut self, max_height: BlockHeight) -> Result<BlockHeight, WalletError> {
        let origin = self.seed.block_height();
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
        // Preflight is what makes acquisition all-or-nothing.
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

/// Deep-copies an in-memory note commitment tree via its store API.
///
/// `ShardTree` / `MemoryShardStore` are not `Clone`; this rebuilds an
/// equivalent tree so callers can mutate a candidate and commit only on
/// success.
pub(super) fn clone_shard_tree<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
) -> Result<ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>, TreeError>
where
    H: Hashable + Clone + PartialEq,
{
    let src = tree.store();
    let mut dst = MemoryShardStore::empty();

    for root in src
        .get_shard_roots()
        .map_err(shardtree::error::ShardTreeError::Storage)?
    {
        if let Some(shard) = src
            .get_shard(root)
            .map_err(shardtree::error::ShardTreeError::Storage)?
        {
            dst.put_shard(shard)
                .map_err(shardtree::error::ShardTreeError::Storage)?;
        }
    }

    dst.put_cap(
        src.get_cap()
            .map_err(shardtree::error::ShardTreeError::Storage)?,
    )
    .map_err(shardtree::error::ShardTreeError::Storage)?;

    let checkpoint_count = src
        .checkpoint_count()
        .map_err(shardtree::error::ShardTreeError::Storage)?;
    src.for_each_checkpoint(checkpoint_count, |id, checkpoint| {
        dst.add_checkpoint(*id, checkpoint.clone())
    })
    .map_err(shardtree::error::ShardTreeError::Storage)?;

    for id in src
        .retained_checkpoints()
        .map_err(shardtree::error::ShardTreeError::Storage)?
    {
        dst.add_retained_checkpoint(id)
            .map_err(shardtree::error::ShardTreeError::Storage)?;
    }

    Ok(ShardTree::new(dst, tree.max_checkpoints()))
}

/// Checkpoints `height` in this pool — every accepted height, in all three
/// pools, so anchors stay computable per block. Uses `ShardTree::checkpoint`
/// so checkpoints written without an append are pruned too.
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
        if tree.store().max_checkpoint_id()?.as_ref() >= Some(&height) {
            return Err(WalletError::ChainDiscontinuity(height));
        }
        let added = tree
            .checkpoint(height)
            .map_err(WalletError::CommitmentTree)?;
        // Unreachable under the guard above; stay loud.
        if !added {
            return Err(WalletError::ChainDiscontinuity(height));
        }
    }
    Ok(())
}

/// Appends one scanned block's bundle commitments with the scanner-provided
/// retention markers, then checkpoints the accepted height.
fn append_block_commitments<H, Nf, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    bundles: &ScannedBundles<H, Nf>,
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

    // Reconcile the two position authorities: the block's chain metadata
    // declares where the tree ended up, and the mirror's own structure
    // says where its appends landed. A wallet ever seeded or corrupted
    // out of step with the chain diverges here — loudly, at this block —
    // instead of at the first witness that fails to bind.
    let expected = bundles
        .final_tree_size()
        .checked_sub(1)
        .map(|size| Position::from(u64::from(size)));
    if tree.max_leaf_position(None)? != expected {
        return Err(WalletError::ChainDiscontinuity(height));
    }

    ensure_block_checkpoint(tree, height)
}

impl<P: Parameters + Clone> WalletWrite for Wallet<P> {
    type UtxoRef = OutPoint;

    fn queue_rescan(&mut self, _range: std::ops::Range<BlockHeight>) -> Result<(), WalletError> {
        // The in-memory projection consumes each block once and retains only
        // its derived state: there is nothing here to re-scan. A rescan
        // request cannot be honored — the process must be restarted, replaying
        // from the birthday. Refuse rather than pretend.
        Err(WalletError::RescanUnsupported)
    }

    fn create_account(
        &mut self,
        _account_name: &str,
        _seed: &SecretVec<u8>,
        _birthday: &AccountBirthday,
        _key_source: Option<&str>,
    ) -> Result<(AccountId, UnifiedSpendingKey), WalletError> {
        // Accounts 0 and 1 are installed once at boot; the wallet never
        // derives spending keys from a seed.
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
        // The viewing keys of accounts 0 and 1 are installed once at boot.
        Err(WalletError::FixedAccountsOnly)
    }

    fn delete_account(&mut self, _account: AccountId) -> Result<(), WalletError> {
        // The namespace cannot survive deletion of either account.
        Err(WalletError::FixedAccountsOnly)
    }

    fn set_account_name(&mut self, _account: AccountId, _name: &str) -> Result<(), WalletError> {
        // Accounts 0 and 1 are named by their role, not by a stored name.
        Err(WalletError::FixedAccountsOnly)
    }

    fn get_next_available_address(
        &mut self,
        _account: AccountId,
        _request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, WalletError> {
        // This wallet generates no addresses; receivers are derived on demand
        // from the fixed UFVKs by the application.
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
        // The one writer for chain knowledge: scanning and chain-state
        // adoption call it. Reorg correction is the caller's loop.
        self.zebra_tip = Some(tip_height);
        Ok(())
    }

    fn prune_scan_queue_below(
        &mut self,
        _height: BlockHeight,
        _retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, WalletError> {
        // There is no scan queue: scanning is one linear range.
        Ok(0)
    }

    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<AccountId>>,
    ) -> Result<(), WalletError> {
        self.put_blocks_after(&super::block_metadata(from_state), blocks)
    }

    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<AccountId>,
    ) -> Result<Self::UtxoRef, WalletError> {
        // The mint never receives, stores, or spends transparent money;
        // the only transparent flow is the vault unshield, which spends
        // shielded notes. Nothing can deliver a UTXO here.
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
                // A mempool observation must not downgrade a known mined
                // status.
                self.transaction_statuses
                    .entry(txid)
                    .or_insert(TransactionStatus::NotInMainChain);
            }
        }

        // Memos for mempool observations. Scanned-block memos arrive via
        // `store_scanned_memo`: upstream's ScannedBlock drops note
        // plaintexts, so the run loop extracts memos from the block.
        for output in received_tx.sapling_outputs() {
            if let Ok(memo) = Memo::from_bytes(output.memo().as_slice()) {
                self.memos.insert(
                    NoteId::new(
                        txid,
                        ShieldedPool::Sapling,
                        u16::try_from(output.index()).expect("Sapling output index fits in u16"),
                    ),
                    memo,
                );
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
            // Not yet broadcast-mined; a previously learned mined status is
            // never downgraded.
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

            // Record spends of wallet outputs from the raw bundles, then
            // release the locks on every output now recorded as spent: the
            // spend records themselves protect against double selection.
            if let Some(bundle) = tx.sapling_bundle() {
                for spend in bundle.shielded_spends() {
                    if let Some(note_id) = self.sapling_nullifiers.get(spend.nullifier()) {
                        self.sapling_note_spends.insert(*note_id, txid);
                        self.locks.remove(&OutputRef::from(*note_id));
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
                // Nothing has been applied; there is nothing to truncate.
                return Ok(max_height);
            }

            return self.truncate_to_origin(max_height);
        };

        // Trees first on clones: on failure the live trees and tables stay
        // untouched. `try_truncate_trees_to` commits all three only after each
        // truncation succeeds.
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
            Some(_) => return Err(WalletError::ChainDiscontinuity(height)),
            None => {}
        }

        if self.blocks.is_empty() || self.tip().block_height() <= height {
            // Adoption is knowledge — through the one writer.
            self.update_chain_tip(height)?;
            return Ok(());
        }

        // Restore the rollback boundary in retained trees, preserving marked
        // leaves and their witness paths. Publish only after all pools succeed.
        let retention = Retention::Checkpoint {
            id: height,
            marking: Marking::None,
        };
        let mut sapling = clone_shard_tree(&self.sapling_tree)?;
        let mut orchard = clone_shard_tree(&self.orchard_tree)?;
        let mut ironwood = clone_shard_tree(&self.ironwood_tree)?;

        // Remove abandoned checkpoint records before insertion so a full
        // window cannot immediately prune the restored checkpoint. Tree
        // nodes remain available for the frontier merge.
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
            self.seed = super::block_metadata(&chain_state);
        }
        // Adoption is knowledge — through the one writer.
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

        // Height to which acknowledged accounts may have their birthday lowered.
        let new_birthday = chain_state.block_height() + 1;

        // Empty acknowledgement set: refuse only when every account would need
        // its birthday lowered to reach the rewind target.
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

        // Upstream rewinds by height alone; hash validation belongs to
        // `truncate_to_chain_state`.
        let rewind_target = chain_state.block_height();

        // Nothing applied above the target: birthdays only.
        if self.tip().block_height() <= rewind_target {
            self.lower_account_birthdays(&reset_account_birthdays, new_birthday);
            return Ok(());
        }

        // Retention bounds rewinding: the floor is the trees' oldest
        // retained checkpoint, never a tip.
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
    ) -> Result<
        Vec<(
            transparent::address::TransparentAddress,
            zcash_client_backend::wallet::TransparentAddressMetadata,
        )>,
        WalletError,
    > {
        // `create_proposed_transactions` always calls this, including `n == 0`
        // (no transparent change). The mint does not derive transparent
        // receivers; a zero request is a no-op, not a policy error.
        if n == 0 {
            return Ok(Vec::new());
        }
        Err(WalletError::FixedAccountsOnly)
    }

    fn reserve_next_n_internal_addresses(
        &mut self,
        _account_id: AccountId,
        n: usize,
    ) -> Result<
        Vec<(
            transparent::address::TransparentAddress,
            zcash_client_backend::wallet::TransparentAddressMetadata,
        )>,
        WalletError,
    > {
        // Same as ephemeral: `n == 0` is a no-op; the mint does not derive
        // transparent receivers.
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
        _address: &transparent::address::TransparentAddress,
        _offset_seconds: u32,
    ) -> Result<Option<SystemTime>, WalletError> {
        // No transparent address is tracked, so there is nothing to schedule.
        Ok(None)
    }

    fn mark_transparent_addresses_exposed(
        &mut self,
        exposures: &[(transparent::address::TransparentAddress, BlockHeight)],
    ) -> Result<(), WalletError> {
        // The wallet tracks no transparent addresses; an empty request is a
        // no-op, any other is unrecognized.
        if exposures.is_empty() {
            Ok(())
        } else {
            Err(WalletError::FixedAccountsOnly)
        }
    }

    fn notify_address_checked(
        &mut self,
        _request: TransactionsInvolvingAddress,
        _as_of_height: BlockHeight,
    ) -> Result<(), WalletError> {
        // No address-check state is maintained.
        Ok(())
    }
}

impl<P: Parameters> Wallet<P> {
    /// [`WalletWrite::put_blocks`] from the applied tip `from_tip`. The
    /// per-height checkpoint is `ensure_block_checkpoint`'s to create.
    pub(crate) fn put_blocks_after(
        &mut self,
        from_tip: &BlockMetadata,
        blocks: Vec<ScannedBlock<AccountId>>,
    ) -> Result<(), WalletError> {
        let Some(first) = blocks.first() else {
            return Ok(());
        };

        // Continuity: the batch must start exactly at the block after
        // `from_tip`, heights must be sequential, and `from_tip` must be
        // the wallet's applied tip. All checks run before any mutation.
        if from_tip.block_height() + 1 != first.height() {
            return Err(WalletError::ChainDiscontinuity(first.height()));
        }
        for pair in blocks.windows(2) {
            if pair[0].height() + 1 != pair[1].height() {
                return Err(WalletError::ChainDiscontinuity(pair[1].height()));
            }
        }
        match self.blocks.last_key_value() {
            Some((&applied_tip, metadata)) if applied_tip == from_tip.block_height() => {
                if metadata.block_hash() != from_tip.block_hash() {
                    return Err(WalletError::ChainDiscontinuity(applied_tip));
                }
            }
            // Either a gap below our applied tip (stale or replayed state) or
            // a from-state above it: both would desynchronize note commitment
            // positions.
            Some((&applied_tip, _)) => return Err(WalletError::ChainDiscontinuity(applied_tip)),
            // First batch: `from_tip` must be the recorded boot origin.
            None => {
                if from_tip.block_height() != self.seed.block_height()
                    || from_tip.block_hash() != self.seed.block_hash()
                {
                    return Err(WalletError::ChainDiscontinuity(from_tip.block_height()));
                }
            }
        }

        // Ordinary Orchard is a compatibility commitment tree only: never
        // persist received notes. Refuse a decryptable Orchard output rather
        // than apply the block and lose the value from wallet state.
        for block in &blocks {
            for wtx in block.transactions() {
                if !wtx.orchard_outputs().is_empty() {
                    return Err(WalletError::UnexpectedOrchardReceive);
                }
            }
        }

        // Append commitments on clones of the three trees. Only after the
        // full batch succeeds are the live trees replaced, so a mid-batch
        // tree failure leaves wallet state (including trees) unchanged.
        let mut sapling_tree = clone_shard_tree(&self.sapling_tree)?;
        let mut orchard_tree = clone_shard_tree(&self.orchard_tree)?;
        let mut ironwood_tree = clone_shard_tree(&self.ironwood_tree)?;
        for block in &blocks {
            let height = block.height();
            append_block_commitments(&mut sapling_tree, block.sapling(), height)?;
            append_block_commitments(&mut orchard_tree, block.orchard(), height)?;
            append_block_commitments(&mut ironwood_tree, block.ironwood(), height)?;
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

                for output in wtx.sapling_outputs() {
                    let note_id = NoteId::new(
                        txid,
                        ShieldedPool::Sapling,
                        // Sapling bundle output counts are bounded far below
                        // 2^16 by consensus; upstream in-memory wallets make
                        // the same assumption.
                        u16::try_from(output.index()).expect("Sapling output index fits in u16"),
                    );
                    self.sapling_notes.insert(note_id, output.clone());
                    if let Some(nf) = output.nf() {
                        self.sapling_nullifiers.insert(*nf, note_id);
                    }
                }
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

            // Spends are recorded from the scanner's matched `WalletSpend`s.
            // The watch list the scanner matched against came from this
            // wallet, so every spend of an owned note is present, already
            // account-tagged. The nullifier map carries only foreign
            // nullifiers — upstream's gap-scan recovery mechanism, useless
            // to a wallet that scans contiguously from its birthday — and
            // owned spends never appear in it. (A note cannot be spent in
            // the block that creates it, and the mint applies one block per
            // `put_blocks_after` call, so same-batch create-and-spend
            // cannot arise.)
            for wtx in block.transactions() {
                let txid = wtx.txid();
                for spend in wtx.sapling_spends() {
                    if let Some(note_id) = self.sapling_nullifiers.get(spend.nf()) {
                        self.sapling_note_spends.insert(*note_id, txid);
                    }
                }
                for spend in wtx.ironwood_spends() {
                    if let Some(note_id) = self.ironwood_nullifiers.get(spend.nf()) {
                        self.ironwood_note_spends.insert(*note_id, txid);
                    }
                }
            }

            self.blocks.insert(height, block.to_block_metadata());
        }

        // Scanning verified this far: knowledge follows, through the writer.
        if let Some((&applied, _)) = self.blocks.last_key_value() {
            self.update_chain_tip(applied)?;
        }
        Ok(())
    }
}
