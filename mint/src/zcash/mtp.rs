use std::collections::VecDeque;
use std::future::Future;
use std::time::SystemTime;

use time::Timestamp;
use zcash_client_backend::util::Clock;
use zcash_protocol::consensus::BlockHeight;

const MTP_WINDOW: usize = 11;

pub const MTP_LAG_BLOCKS: u32 = MTP_WINDOW as u32 / 2;
const MAX_TIME_SINCE_MEDIAN: i64 = 90 * 60;

#[derive(Clone, Debug, Default)]
pub struct MtpTracker {
    blocktimes: VecDeque<(BlockHeight, u32)>,
}

impl MtpTracker {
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

    fn update(&mut self, height: BlockHeight, timestamp: u32) {
        if self.blocktimes.len() >= MTP_WINDOW {
            self.blocktimes.pop_front();
        }
        self.blocktimes.push_back((height, timestamp));
    }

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

impl Clock for MtpTracker {
    fn now(&self) -> SystemTime {
        self.next()
            .expect("FATAL: MTP unavailable while building a transaction")
            .into()
    }
}
