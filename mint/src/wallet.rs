mod input;
mod read;
mod trees;
mod write;

pub use read::WalletError;

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

use incrementalmerkletree::{Marking, Retention};
use orchard::note::Nullifier as OrchardNullifier;
use orchard::tree::MerkleHashOrchard;
use orchard::NOTE_COMMITMENT_TREE_DEPTH as ORCHARD_NOTE_COMMITMENT_TREE_DEPTH;
use sapling::{
    Node, Nullifier as SaplingNullifier,
    NOTE_COMMITMENT_TREE_DEPTH as SAPLING_NOTE_COMMITMENT_TREE_DEPTH,
};
use shardtree::error::ShardTreeError;
use shardtree::store::memory::MemoryShardStore;
use shardtree::ShardTree;
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::data_api::locking::LockOwner;
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_backend::data_api::{
    BlockMetadata, SentTransactionOutput, TransactionStatus, WalletWrite, IRONWOOD_SHARD_HEIGHT,
    ORCHARD_SHARD_HEIGHT, SAPLING_SHARD_HEIGHT,
};
use zcash_client_backend::scanning::ScanningKeys;
use zcash_client_backend::wallet::{NoteId, OutputRef, WalletIronwoodOutput, WalletSaplingOutput};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::block::BlockHash;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, Parameters, TxIndex};
use zcash_protocol::memo::Memo;
use zip32::{AccountId, Scope};

pub const CONFIRMATIONS: ConfirmationsPolicy = ConfirmationsPolicy::MIN;

fn from_infallible<T>(result: Result<T, Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => match error {},
    }
}

const MAX_CHECKPOINTS: usize = 100;

pub(crate) type TreeError = ShardTreeError<Infallible>;

pub struct Wallet<P: Parameters> {
    #[expect(dead_code, reason = "was read only by the upstream test harness")]
    network: P,
    account_birthdays: BTreeMap<AccountId, BlockHeight>,
    ufvks: BTreeMap<AccountId, UnifiedFullViewingKey>,

    scanning_keys: ScanningKeys<AccountId, (AccountId, Scope)>,

    zebra_tip: Option<BlockHeight>,

    blocks: BTreeMap<BlockHeight, BlockMetadata>,

    seed: BlockMetadata,

    transactions: BTreeMap<TxId, Transaction>,
    transaction_statuses: BTreeMap<TxId, TransactionStatus>,
    transaction_indices: BTreeMap<TxId, TxIndex>,

    trusted_transactions: BTreeSet<TxId>,

    sapling_notes: BTreeMap<NoteId, WalletSaplingOutput<AccountId>>,
    ironwood_notes: BTreeMap<NoteId, WalletIronwoodOutput<AccountId>>,

    memos: BTreeMap<NoteId, Memo>,

    sapling_note_spends: BTreeMap<NoteId, TxId>,
    ironwood_note_spends: BTreeMap<NoteId, TxId>,

    sapling_nullifiers: BTreeMap<SaplingNullifier, NoteId>,
    ironwood_nullifiers: BTreeMap<OrchardNullifier, NoteId>,

    sent_outputs: BTreeMap<TxId, Vec<SentTransactionOutput<AccountId>>>,

    locks: BTreeMap<OutputRef, (LockOwner, BlockHeight)>,

    sapling_tree: ShardTree<
        MemoryShardStore<Node, BlockHeight>,
        SAPLING_NOTE_COMMITMENT_TREE_DEPTH,
        SAPLING_SHARD_HEIGHT,
    >,
    orchard_tree: ShardTree<
        MemoryShardStore<MerkleHashOrchard, BlockHeight>,
        { ORCHARD_NOTE_COMMITMENT_TREE_DEPTH as u8 },
        ORCHARD_SHARD_HEIGHT,
    >,
    ironwood_tree: ShardTree<
        MemoryShardStore<MerkleHashOrchard, BlockHeight>,
        { ORCHARD_NOTE_COMMITMENT_TREE_DEPTH as u8 },
        IRONWOOD_SHARD_HEIGHT,
    >,
}

impl<P: Parameters> Wallet<P> {
    pub fn new(
        ufvks: impl IntoIterator<Item = (AccountId, UnifiedFullViewingKey)>,
        chain_state: &ChainState,
        network: P,
    ) -> Result<Self, TreeError> {
        let ufvks: BTreeMap<AccountId, UnifiedFullViewingKey> = ufvks.into_iter().collect();
        let scanning_keys = ScanningKeys::from_account_ufvks(ufvks.clone());
        let birthday = chain_state.block_height() + 1;
        let account_birthdays = ufvks.keys().map(|&id| (id, birthday)).collect();
        let mut wallet = Self {
            network,
            ufvks,
            scanning_keys,
            zebra_tip: None,
            account_birthdays,
            blocks: BTreeMap::new(),
            seed: block_metadata(chain_state),
            transactions: BTreeMap::new(),
            transaction_statuses: BTreeMap::new(),
            transaction_indices: BTreeMap::new(),
            trusted_transactions: BTreeSet::new(),
            sapling_notes: BTreeMap::new(),
            ironwood_notes: BTreeMap::new(),
            memos: BTreeMap::new(),
            sapling_note_spends: BTreeMap::new(),
            ironwood_note_spends: BTreeMap::new(),
            sapling_nullifiers: BTreeMap::new(),
            ironwood_nullifiers: BTreeMap::new(),
            sent_outputs: BTreeMap::new(),
            locks: BTreeMap::new(),
            sapling_tree: ShardTree::new(MemoryShardStore::empty(), MAX_CHECKPOINTS),
            orchard_tree: ShardTree::new(MemoryShardStore::empty(), MAX_CHECKPOINTS),
            ironwood_tree: ShardTree::new(MemoryShardStore::empty(), MAX_CHECKPOINTS),
        };
        let retention = Retention::Checkpoint {
            id: chain_state.block_height(),
            marking: Marking::Reference,
        };
        wallet
            .sapling_tree
            .insert_frontier(chain_state.final_sapling_tree().clone(), retention)?;
        wallet
            .orchard_tree
            .insert_frontier(chain_state.final_orchard_tree().clone(), retention)?;
        wallet
            .ironwood_tree
            .insert_frontier(chain_state.final_ironwood_tree().clone(), retention)?;
        Ok(wallet)
    }

    pub fn scanning_keys(&self) -> &ScanningKeys<AccountId, (AccountId, Scope)> {
        &self.scanning_keys
    }

    pub(crate) fn birthday_of(&self, account: AccountId) -> Option<BlockHeight> {
        self.account_birthdays.get(&account).copied()
    }

    pub(crate) fn wallet_birthday(&self) -> Option<BlockHeight> {
        self.account_birthdays.values().copied().min()
    }

    pub fn block_hash_at(&self, height: BlockHeight) -> Option<BlockHash> {
        self.blocks
            .get(&height)
            .map(|m| m.block_hash())
            .or_else(|| (height == self.seed.block_height()).then(|| self.seed.block_hash()))
    }

    pub fn block_metadata_at(&self, height: BlockHeight) -> Option<BlockMetadata> {
        self.blocks
            .get(&height)
            .cloned()
            .or_else(|| (height == self.seed.block_height()).then_some(self.seed))
    }

    pub fn tip(&self) -> BlockMetadata {
        self.blocks
            .last_key_value()
            .map(|(_, metadata)| *metadata)
            .unwrap_or(self.seed)
    }

    pub fn truncate_to(&mut self, max_height: BlockHeight) -> Result<BlockMetadata, WalletError> {
        let height = WalletWrite::truncate_to_height(self, max_height)?;
        self.block_metadata_at(height)
            .ok_or(WalletError::TruncationTargetUnavailable(height))
    }
}

pub fn block_metadata(state: &ChainState) -> BlockMetadata {
    let sapling_size =
        u32::try_from(state.final_sapling_tree().tree_size()).expect("tree size fits u32");
    let orchard_size =
        u32::try_from(state.final_orchard_tree().tree_size()).expect("tree size fits u32");
    let ironwood_size =
        u32::try_from(state.final_ironwood_tree().tree_size()).expect("tree size fits u32");
    BlockMetadata::from_parts(
        state.block_height(),
        state.block_hash(),
        Some(sapling_size),
        Some(orchard_size),
        Some(ironwood_size),
    )
}
