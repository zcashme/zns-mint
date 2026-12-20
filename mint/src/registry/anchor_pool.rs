use std::collections::{BTreeMap, BTreeSet};

use orchard::note::Nullifier;
use zcash_protocol::consensus::BlockHeight;

pub const ANCHOR_POOL_SIZE: usize = 40;

pub fn is_ceremony_fill(zero_value_outputs: usize, name_notes: usize) -> bool {
    zero_value_outputs == ANCHOR_POOL_SIZE && name_notes == 0
}

#[derive(Default, Clone)]
pub struct AnchorPool {
    live: BTreeSet<Nullifier>,
    checkpoints: BTreeMap<BlockHeight, BTreeSet<Nullifier>>,
}

impl AnchorPool {
    pub fn contains(&self, nf: &Nullifier) -> bool {
        self.live.contains(nf)
    }

    pub fn live(&self) -> &BTreeSet<Nullifier> {
        &self.live
    }

    pub fn at(&self, height: BlockHeight) -> Option<&BTreeSet<Nullifier>> {
        self.checkpoints
            .range(..=height)
            .next_back()
            .map(|(_, pool)| pool)
    }

    pub fn adopted(&self) -> bool {
        !self.checkpoints.is_empty()
    }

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

    pub fn truncate_to(&mut self, height: BlockHeight) {
        self.checkpoints.retain(|&h, _| h <= height);
        self.live = self
            .checkpoints
            .last_key_value()
            .map(|(_, pool)| pool.clone())
            .unwrap_or_default();
    }
}
