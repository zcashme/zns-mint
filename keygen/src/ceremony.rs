//! Anchor broadcast classification.
//!
//! The ceremony runs straight through in one process. These pure helpers
//! decide what the anchor's chain presence means for the birthday.

/// Best-chain confirmations required before the inclusion height becomes the birthday.
///
/// One confirmation shows that the anchor entered a block. That block can still
/// be reorged, so it is not the birthday. Ten confirmations is the depth at
/// which this ceremony treats the inclusion height as fixed. The birthday is
/// that block's height, not the chain tip and not the height plus this depth.
pub const ANCHOR_CONFIRMATIONS: u32 = 10;

/// What a lookup of the anchor txid means for the birthday.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorLookup {
    /// The node does not have this txid in the mempool or the best chain.
    Absent,
    /// In the mempool, or mined on the best chain with fewer than [`ANCHOR_CONFIRMATIONS`].
    ///
    /// `height` is missing for a mempool transaction. `confirmations` is missing
    /// or still below the required depth.
    Pending {
        height: Option<i64>,
        confirmations: Option<u64>,
    },
    /// Zebra still has the transaction, but only on a side chain.
    ///
    /// A negative height, including `-1`, is not a mining candidate. The
    /// transaction has to be submitted again so the node can accept it into the
    /// mempool or reject it as expired.
    SideChain,
    /// Best-chain block that contains the anchor, after [`ANCHOR_CONFIRMATIONS`].
    Confirmed { birthday: u32 },
}

/// The next step for the anchor. None of these builds a different transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastAction {
    /// The txid is unknown. Submit the anchor transaction and no other.
    SendStored,
    /// The txid is known, but its birthday is not confirmed. Do not finalize.
    AwaitConfirmation,
    /// The inclusion height is confirmed. Persist it and finalize.
    Confirmed { birthday: u32 },
}

/// Blocks from `inclusion` up to and including `tip`. `None` when `inclusion` is above `tip`.
pub fn depth_on_tip(tip: u32, inclusion: u32) -> Option<u32> {
    tip.checked_sub(inclusion)?.checked_add(1)
}

/// Header steps followed from the tip. A deeper inclusion stays pending.
pub const HEADER_WALK_LIMIT: u32 = 64;

/// Confirmation count passed to [`classify_anchor`].
///
/// Below [`ANCHOR_CONFIRMATIONS`] this is the depth. Through
/// [`HEADER_WALK_LIMIT`] it is the depth only when the inclusion is linked
/// to the tip. Otherwise the anchor stays pending.
pub fn confirmations_for_depth(depth: u32, linked: Option<bool>) -> Option<u64> {
    if depth < ANCHOR_CONFIRMATIONS {
        return Some(u64::from(depth));
    }
    if depth > HEADER_WALK_LIMIT {
        return None;
    }
    match linked {
        Some(true) => Some(u64::from(depth)),
        Some(false) | None => None,
    }
}

/// Classify a verbose `getrawtransaction` result.
///
/// A missing height, a missing confirmation count, or fewer than
/// [`ANCHOR_CONFIRMATIONS`] stays pending. A negative height is a side chain.
/// The chain tip is not an input.
pub fn classify_anchor(height: Option<i64>, confirmations: Option<u64>) -> AnchorLookup {
    if matches!(height, Some(height) if height < 0) {
        return AnchorLookup::SideChain;
    }
    if let (Some(height), Some(confirmations)) = (height, confirmations)
        && height >= 0
        && confirmations >= u64::from(ANCHOR_CONFIRMATIONS)
        && let Ok(birthday) = u32::try_from(height)
    {
        return AnchorLookup::Confirmed { birthday };
    }
    AnchorLookup::Pending {
        height,
        confirmations,
    }
}

/// Decide the broadcast step from a lookup that has already been performed.
pub fn broadcast_action(lookup: AnchorLookup) -> BroadcastAction {
    match lookup {
        AnchorLookup::Absent | AnchorLookup::SideChain => BroadcastAction::SendStored,
        AnchorLookup::Pending { .. } => BroadcastAction::AwaitConfirmation,
        AnchorLookup::Confirmed { birthday } => BroadcastAction::Confirmed { birthday },
    }
}
