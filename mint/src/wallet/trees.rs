//! `WalletCommitmentTrees` over Wallet's direct upstream shard trees, plus
//! the Ironwood witness/anchor reads that bundle construction consumes.

use std::convert::Infallible;

use incrementalmerkletree::{Address, MerklePath, Position};
use orchard::tree::{Anchor, MerkleHashOrchard};
use orchard::NOTE_COMMITMENT_TREE_DEPTH as ORCHARD_NOTE_COMMITMENT_TREE_DEPTH;
use sapling::{Node, NOTE_COMMITMENT_TREE_DEPTH as SAPLING_NOTE_COMMITMENT_TREE_DEPTH};
use shardtree::error::ShardTreeError;
use shardtree::store::memory::MemoryShardStore;
use shardtree::store::ShardStore;
use shardtree::ShardTree;
use zcash_client_backend::data_api::chain::CommitmentTreeRoot;
use zcash_client_backend::data_api::{
    WalletCommitmentTrees, IRONWOOD_SHARD_HEIGHT, ORCHARD_SHARD_HEIGHT, SAPLING_SHARD_HEIGHT,
};
use zcash_protocol::consensus::{BlockHeight, Parameters};

use super::write::clone_shard_tree;
use super::{TreeError, Wallet};

type IronwoodWitness = MerklePath<MerkleHashOrchard, { ORCHARD_NOTE_COMMITMENT_TREE_DEPTH as u8 }>;

impl<P: Parameters> WalletCommitmentTrees for Wallet<P> {
    type Error = Infallible;
    type SaplingShardStore<'a> = MemoryShardStore<Node, BlockHeight>;

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F: FnMut(
            &'a mut ShardTree<
                Self::SaplingShardStore<'a>,
                SAPLING_NOTE_COMMITMENT_TREE_DEPTH,
                SAPLING_SHARD_HEIGHT,
            >,
        ) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        callback(&mut self.sapling_tree)
    }

    fn put_sapling_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<Node>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        // All or nothing: a failed batch restores the saved tree.
        let saved_tree = clone_shard_tree(&self.sapling_tree)?;
        if let Err(error) = self.with_sapling_tree_mut(|tree| {
            for (root, index) in roots.iter().zip(start_index..) {
                tree.insert(
                    Address::from_parts(SAPLING_SHARD_HEIGHT.into(), index),
                    *root.root_hash(),
                )?;
            }
            Ok::<_, ShardTreeError<Self::Error>>(())
        }) {
            self.sapling_tree = saved_tree;
            return Err(error);
        }
        Ok(())
    }

    fn get_sapling_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<Node>, ShardTreeError<Self::Error>> {
        self.with_sapling_tree_mut(|tree| {
            let address = Address::from_parts(SAPLING_SHARD_HEIGHT.into(), index);
            Ok(tree
                .store()
                .get_shard(address)
                .map_err(ShardTreeError::Storage)?
                .and_then(|shard| match shard.root() {
                    root if root.is_leaf() => root.leaf_value().copied(),
                    root => root
                        .annotation()
                        .and_then(|annotation| annotation.as_deref().copied()),
                }))
        })
    }

    type OrchardShardStore<'a> = MemoryShardStore<MerkleHashOrchard, BlockHeight>;

    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F: FnMut(
            &'a mut ShardTree<
                Self::OrchardShardStore<'a>,
                { ORCHARD_NOTE_COMMITMENT_TREE_DEPTH as u8 },
                ORCHARD_SHARD_HEIGHT,
            >,
        ) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        callback(&mut self.orchard_tree)
    }

    fn put_orchard_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        // All or nothing: a failed batch restores the saved tree.
        let saved_tree = clone_shard_tree(&self.orchard_tree)?;
        if let Err(error) = self.with_orchard_tree_mut(|tree| {
            for (root, index) in roots.iter().zip(start_index..) {
                tree.insert(
                    Address::from_parts(ORCHARD_SHARD_HEIGHT.into(), index),
                    *root.root_hash(),
                )?;
            }
            Ok::<_, ShardTreeError<Self::Error>>(())
        }) {
            self.orchard_tree = saved_tree;
            return Err(error);
        }
        Ok(())
    }

    fn get_orchard_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        self.with_orchard_tree_mut(|tree| {
            let address = Address::from_parts(ORCHARD_SHARD_HEIGHT.into(), index);
            Ok(tree
                .store()
                .get_shard(address)
                .map_err(ShardTreeError::Storage)?
                .and_then(|shard| match shard.root() {
                    root if root.is_leaf() => root.leaf_value().copied(),
                    root => root
                        .annotation()
                        .and_then(|annotation| annotation.as_deref().copied()),
                }))
        })
    }

    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F: FnMut(
            &'a mut ShardTree<
                Self::OrchardShardStore<'a>,
                { ORCHARD_NOTE_COMMITMENT_TREE_DEPTH as u8 },
                IRONWOOD_SHARD_HEIGHT,
            >,
        ) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        callback(&mut self.ironwood_tree).map(Some)
    }
}

impl<P: Parameters> Wallet<P> {
    /// The Ironwood witness at `anchor_height` for the note at `position`.
    ///
    /// `Ok(None)` means no witness exists yet at that checkpoint (note not
    /// yet observed under that anchor); errors are tree-structural.
    pub fn ironwood_witness(
        &mut self,
        position: Position,
        anchor_height: BlockHeight,
    ) -> Result<Option<IronwoodWitness>, TreeError> {
        // with_ironwood_tree_mut wraps the callback's Ok payload in an
        // outer Option; `?` then flatten collapses both layers.
        let witnessed = self.with_ironwood_tree_mut(|tree| {
            tree.witness_at_checkpoint_id_caching(position, &anchor_height)
        })?;
        Ok(witnessed.flatten())
    }

    /// The Ironwood tree root at `anchor_height` as an Orchard-family
    /// anchor for the builder.
    pub fn ironwood_anchor(
        &mut self,
        anchor_height: BlockHeight,
    ) -> Result<Option<Anchor>, TreeError> {
        let root =
            self.with_ironwood_tree_mut(|tree| tree.root_at_checkpoint_id(&anchor_height))?;
        Ok(root.flatten().map(Into::into))
    }
}
