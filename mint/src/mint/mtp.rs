//! Zcash on-chain Median Time Past (MTP).
use std::collections::VecDeque;
use std::future::Future;
use std::sync::OnceLock;

use time::Timestamp;
use zcash_protocol::consensus::BlockHeight;

/// The MTP window size, a Zcash consensus constant
const MTP_WINDOW: usize = 11;
/// Consensus upper bound on a header's time relative to its preceding median.
const MAX_TIME_SINCE_MEDIAN: i64 = 90 * 60;

/// The mint's birthday: the MTP of the birthday block, set once at
/// boot by [`MtpTracker::born`] and never changed after.
static BIRTHDAY: OnceLock<Timestamp> = OnceLock::new();

/// Median Time Past Tracker: the last 11 block timestamps.
///
/// A block's MTP is the median of the 11 blocks before it, not counting
/// the block itself (protocol spec §7.6), as Zebra and Zakura take it.
/// [`Self::admit`] gives a block its MTP; [`Self::next`] is the MTP of
/// the block after the last one recorded.
#[derive(Clone, Debug, Default)]
pub struct MtpTracker {
    blocktimes: VecDeque<(BlockHeight, u32)>,
}

impl MtpTracker {
    /// Registers the day-zero anchor: the MTP of the mint's birthday block.
    pub fn born(birthday: Timestamp) {
        // `set` bounces the rejected value back, not the incumbent, so
        // read the incumbent for the comparison.
        if BIRTHDAY.set(birthday).is_err() {
            assert_eq!(
                BIRTHDAY.get(),
                Some(&birthday),
                "FATAL: the mint cannot be born twice with different birthdays"
            );
        }
    }

    /// Days since the mint's birthday. `None` when [`Self::next`] is.
    pub fn current_day(&self) -> Option<i64> {
        let birthday = BIRTHDAY.get().expect("FATAL: the mint was never born");
        self.next().map(|mtp| (mtp - *birthday).whole_days())
    }

    /// Fills the tracker with the block timestamps ending at `till`, so
    /// MTP is available immediately at boot and after reorgs.
    /// These seed headers do not include their preceding windows; Zebra
    /// validates them. Subsequent blocks are checked by [`Self::admit`].
    pub async fn backfill<F, Fut, E>(&mut self, till: BlockHeight, mut fetch: F) -> Result<(), E>
    where
        F: FnMut(BlockHeight) -> Fut,
        Fut: Future<Output = Result<u32, E>>,
    {
        let till_u32 = u32::from(till);
        let start = till_u32.saturating_sub(MTP_WINDOW as u32 - 1);

        for h in start..=till_u32 {
            let height = BlockHeight::from_u32(h);
            let timestamp = fetch(height).await?;
            self.update(height, timestamp);
        }

        Ok(())
    }

    /// Records a block's header timestamp.
    fn update(&mut self, height: BlockHeight, timestamp: u32) {
        if self.blocktimes.len() >= MTP_WINDOW {
            self.blocktimes.pop_front();
        }
        self.blocktimes.push_back((height, timestamp));
    }

    /// Admits block `height`, the one after the last recorded: its header
    /// time must be after the block's MTP and at most 90 minutes past it,
    /// as consensus requires. Records the time and returns the block's MTP.
    pub fn admit(
        &mut self,
        height: BlockHeight,
        timestamp: u32,
    ) -> Result<Timestamp, &'static str> {
        let mtp = self.next().ok_or("preceding median unavailable")?;
        if self.blocktimes.back().map(|(last, _)| *last + 1) != Some(height) {
            return Err("block height does not follow the last recorded");
        }
        let time = i64::from(timestamp);
        if time <= mtp.as_seconds() {
            return Err("block time is not after the previous median");
        }
        if time > mtp.as_seconds() + MAX_TIME_SINCE_MEDIAN {
            return Err("block time is more than 90 minutes past the previous median");
        }
        self.update(height, timestamp);
        Ok(mtp)
    }

    /// The MTP of the block after the last one recorded: the median of
    /// the recorded times. `None` when none are recorded.
    pub fn next(&self) -> Option<Timestamp> {
        if self.blocktimes.is_empty() {
            return None;
        }

        let mut stamps: Vec<_> = self.blocktimes.iter().map(|(_, time)| *time).collect();
        stamps.sort_unstable();
        Some(
            Timestamp::from_seconds(stamps[stamps.len() / 2] as i64)
                .expect("block timestamp is a valid u32, always fits in Timestamp"),
        )
    }
}
