use std::collections::BTreeSet;

use orchard::note::Nullifier;

pub const ANCHOR_POOL_SIZE: usize = 40;

pub fn is_ceremony_fill(zero_value_outputs: usize, name_notes: usize) -> bool {
    zero_value_outputs == ANCHOR_POOL_SIZE && name_notes == 0
}

#[derive(Default, Clone)]
pub struct AnchorPool {
    live: BTreeSet<Nullifier>,
}

impl AnchorPool {
    pub fn contains(&self, nf: &Nullifier) -> bool {
        self.live.contains(nf)
    }

    pub fn live(&self) -> &BTreeSet<Nullifier> {
        &self.live
    }

    pub fn adopted(&self) -> bool {
        !self.live.is_empty()
    }

    pub fn adopt(&mut self, anchors: impl IntoIterator<Item = Nullifier>) {
        for nf in anchors {
            if self.live.len() >= ANCHOR_POOL_SIZE {
                break;
            }
            self.live.insert(nf);
        }
    }

    pub fn retire_spent(&mut self, nfs: &[Nullifier], successor: Option<Nullifier>) {
        for nf in nfs {
            self.live.remove(nf);
        }
        if let Some(nf) = successor {
            self.live.insert(nf);
        }
    }
}
