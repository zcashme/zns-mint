//! In-memory wallet database for the ZNS mint.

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

/// One confirmation for every note, trusted or not. The mint never varies
/// it: every library call that takes a policy passes this one, so balance
/// reads, send-max and payments all see the same notes.
pub const CONFIRMATIONS: ConfirmationsPolicy = ConfirmationsPolicy::MIN;

/// The shard store's error type is [`Infallible`]. Callers use this so a
/// store failure is not read as a missing checkpoint.
fn from_infallible<T>(result: Result<T, Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => match error {},
    }
}

/// Maximum checkpoints retained per note commitment tree.
const MAX_CHECKPOINTS: usize = 100;

/// Shard-tree error over the infallible in-memory store: only tree-structural
/// failures (`Query`, `Insert`) are reachable, never storage failures.
pub(crate) type TreeError = ShardTreeError<Infallible>;

/// The in-memory wallet for the two fixed mint accounts.
///
/// Owned shielded pools are Sapling (Treasury payments) and Ironwood
/// (Registry Name Notes and Treasury payments). The ordinary Orchard commitment
/// tree is kept only so scanned blocks can append and checkpoint Orchard
/// commitments in order; this wallet never persists ordinary-Orchard received
/// notes, nullifiers, or spends. Under NU6.3 those inbound payments cannot
/// arise; if a scanned block still surfaces one, `put_blocks` refuses it rather
/// than dropping value.
pub struct Wallet<P: Parameters> {
    #[expect(dead_code, reason = "was read only by the upstream test harness")]
    network: P,
    /// Per-account scan floors. Wallet-wide progress uses the earliest.
    account_birthdays: BTreeMap<AccountId, BlockHeight>,
    /// Exactly account 0 (Treasury) and account 1 (Registry).
    ufvks: BTreeMap<AccountId, UnifiedFullViewingKey>,

    /// Derived from those same UFVKs at birth: the scanner scans exactly
    /// what the wallet stores, by construction.
    scanning_keys: ScanningKeys<AccountId, (AccountId, Scope)>,

    /// The chain tip as last supplied through [`WalletWrite::update_chain_tip`];
    /// never read by a decision — [`Wallet::tip`] owns those.
    zebra_tip: Option<BlockHeight>,

    /// Canonical Zebra blocks this in-memory projection has applied.
    blocks: BTreeMap<BlockHeight, BlockMetadata>,

    /// The boot origin cursor: the block before the birthday.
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

    /// Advisory locks use upstream `OutputRef` and `LockOwner` values directly.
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
        // Checkpoint id is birthday − 1: each frontier is the tree state at
        // the start of the birthday block. Empty frontiers are inserted too —
        // the per-pool origin checkpoint is the scan origin.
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

    /// The wallet's own scanning faculty, born from the same UFVKs.
    pub fn scanning_keys(&self) -> &ScanningKeys<AccountId, (AccountId, Scope)> {
        &self.scanning_keys
    }

    /// Scan floor for one account, if the account is present.
    pub(crate) fn birthday_of(&self, account: AccountId) -> Option<BlockHeight> {
        self.account_birthdays.get(&account).copied()
    }

    /// Earliest account birthday; wallet-wide scan and progress floor.
    pub(crate) fn wallet_birthday(&self) -> Option<BlockHeight> {
        self.account_birthdays.values().copied().min()
    }

    /// The block hash at `height`: an applied block, or the boot origin.
    pub fn block_hash_at(&self, height: BlockHeight) -> Option<BlockHash> {
        self.blocks
            .get(&height)
            .map(|m| m.block_hash())
            .or_else(|| (height == self.seed.block_height()).then(|| self.seed.block_hash()))
    }

    /// Continuity metadata at `height`: an applied block, or the boot origin.
    pub fn block_metadata_at(&self, height: BlockHeight) -> Option<BlockMetadata> {
        self.blocks
            .get(&height)
            .cloned()
            .or_else(|| (height == self.seed.block_height()).then_some(self.seed))
    }

    /// The wallet's position: the highest applied block, or the boot
    /// origin before the first block is applied. Always defined.
    pub fn tip(&self) -> BlockMetadata {
        self.blocks
            .last_key_value()
            .map(|(_, metadata)| *metadata)
            .unwrap_or(self.seed)
    }

    /// Rewinds to the applied block at or below `max_height` and returns
    /// that block's metadata. The committed height can be lower than the
    /// request.
    pub fn truncate_to(&mut self, max_height: BlockHeight) -> Result<BlockMetadata, WalletError> {
        let height = WalletWrite::truncate_to_height(self, max_height)?;
        self.block_metadata_at(height)
            .ok_or(WalletError::TruncationTargetUnavailable(height))
    }
}

/// Scan-cursor metadata implied by a [`ChainState`]: height, hash, tree sizes.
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
