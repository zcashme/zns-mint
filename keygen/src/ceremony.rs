pub const ANCHOR_CONFIRMATIONS: u32 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorLookup {
    Absent,
    Pending {
        height: Option<i64>,
        confirmations: Option<u64>,
    },
    SideChain,
    Confirmed {
        birthday: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastAction {
    SendStored,
    AwaitConfirmation,
    Confirmed { birthday: u32 },
}

pub fn depth_on_tip(tip: u32, inclusion: u32) -> Option<u32> {
    tip.checked_sub(inclusion)?.checked_add(1)
}

pub const HEADER_WALK_LIMIT: u32 = 64;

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

pub fn broadcast_action(lookup: AnchorLookup) -> BroadcastAction {
    match lookup {
        AnchorLookup::Absent | AnchorLookup::SideChain => BroadcastAction::SendStored,
        AnchorLookup::Pending { .. } => BroadcastAction::AwaitConfirmation,
        AnchorLookup::Confirmed { birthday } => BroadcastAction::Confirmed { birthday },
    }
}
