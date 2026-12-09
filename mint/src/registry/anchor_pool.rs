//! The pool of claim anchors.

use std::collections::{BTreeMap, BTreeSet};

use orchard::note::Nullifier;
use zcash_protocol::consensus::BlockHeight;

/// Standing size of the anchor lineage pool; mirrors keygen's NUM_ANCHORS.
pub const ANCHOR_POOL_SIZE: usize = 40;

/// Whether a transaction is keygen-shaped.
pub fn is_ceremony_fill(zero_value_outputs: usize, name_notes: usize) -> bool {
    zero_value_outputs == ANCHOR_POOL_SIZE && name_notes == 0
}

/// The live anchors, and the pool at each height it changed.
#[derive(Default, Clone)]
pub struct AnchorPool {
    live: BTreeSet<Nullifier>,
    checkpoints: BTreeMap<BlockHeight, BTreeSet<Nullifier>>,
}

impl AnchorPool {
    /// Whether `nf` is a live claim-anchor nullifier.
    pub fn contains(&self, nf: &Nullifier) -> bool {
        self.live.contains(nf)
    }

    /// The live set of claim-anchor nullifiers.
    pub fn live(&self) -> &BTreeSet<Nullifier> {
        &self.live
    }

    /// Whether the pool has ever held an anchor.
    pub fn adopted(&self) -> bool {
        !self.checkpoints.is_empty()
    }

    /// Fills the pool's empty slots with `anchors`, in order.
    pub fn adopt(&mut self, height: BlockHeight, anchors: impl IntoIterator<Item = Nullifier>) {
        let held = self.live.len();
        for nf in anchors {
            if self.live.len() >= ANCHOR_POOL_SIZE {
                break;
            }
            self.live.insert(nf);
        }
        if self.live.len() != held {
            self.checkpoints.insert(height, self.live.clone());
        }
    }

    /// Retires the anchors `nfs` spent, and seats `successor`.
    pub fn retire_spent(
        &mut self,
        nfs: &[Nullifier],
        successor: Option<Nullifier>,
        height: BlockHeight,
    ) {
        let mut changed = false;
        for nf in nfs {
            changed |= self.live.remove(nf);
        }
        if let Some(nf) = successor {
            changed |= self.live.insert(nf);
        }
        if changed {
            self.checkpoints.insert(height, self.live.clone());
        }
    }

    /// Rewinds to the pool at `height`.
    pub fn truncate_to(&mut self, height: BlockHeight) {
        self.checkpoints.retain(|&h, _| h <= height);
        self.live = self
            .checkpoints
            .last_key_value()
            .map(|(_, pool)| pool.clone())
            .unwrap_or_default();
    }
}
