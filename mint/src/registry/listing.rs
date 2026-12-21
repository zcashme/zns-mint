use thiserror::Error;
use transparent::address::TransparentAddress;
use zcash_address::unified;
use zcash_protocol::consensus::{target_time_between, BlockHeight};
use zcash_protocol::value::{Zatoshis, COIN};

use crate::note::{Expiry, NameCommitment, JULIAN_YEAR, MAX_TERM_YEARS};
use crate::NETWORK;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuctionTerms {
    pub start_price: Zatoshis,
    pub min_price: Zatoshis,
    pub start: BlockHeight,
    pub end: BlockHeight,
}

impl AuctionTerms {
    pub fn is_valid(&self) -> bool {
        self.end > self.start && self.start_price > self.min_price
    }

    pub fn price_at(&self, height: BlockHeight) -> Option<Zatoshis> {
        if !self.is_valid() || height < self.start || height > self.end {
            return None;
        }
        let span = u128::from(u32::from(self.end) - u32::from(self.start));
        let elapsed = u128::from(u32::from(height) - u32::from(self.start));
        let drop = u128::from(self.start_price.into_u64() - self.min_price.into_u64());
        let fallen = u64::try_from(drop * elapsed / span).ok()?;
        Zatoshis::from_u64(self.start_price.into_u64() - fallen).ok()
    }

    pub(crate) fn decode<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut prices = [Zatoshis::ZERO; 2];
        for price in &mut prices {
            let text = fields.next()?;
            let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
            if whole.is_empty()
                || (whole.len() > 1 && whole.starts_with('0'))
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || frac.len() > 8
                || !frac.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let frac_zats: u64 = if frac.is_empty() {
                0
            } else {
                format!("{frac:0<8}").parse().ok()?
            };
            *price = Zatoshis::from_u64(
                whole
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(COIN)?
                    .checked_add(frac_zats)?,
            )
            .ok()?;
        }
        let mut heights = [BlockHeight::from_u32(0); 2];
        for height in &mut heights {
            let text = fields.next()?;
            if text.is_empty()
                || (text.len() > 1 && text.starts_with('0'))
                || !text.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            *height = BlockHeight::from_u32(text.parse().ok()?);
        }
        let [start_price, min_price] = prices;
        let [start, end] = heights;
        let terms = Self {
            start_price,
            min_price,
            start,
            end,
        };
        terms.is_valid().then_some(terms)
    }

    pub(crate) fn encode(&self) -> String {
        let [start_price, min_price] = [self.start_price, self.min_price].map(|price| {
            let zats = price.into_u64();
            if zats.is_multiple_of(COIN) {
                (zats / COIN).to_string()
            } else {
                format!("{}.{:08}", zats / COIN, zats % COIN)
                    .trim_end_matches('0')
                    .to_owned()
            }
        });
        format!(
            "{start_price}:{min_price}:{}:{}",
            u32::from(self.start),
            u32::from(self.end),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuyTerms {
    pub seller: unified::Address,
    pub pay_to: TransparentAddress,
    pub price: Zatoshis,
    pub dutch: bool,
    pub term: Expiry,
    pub held: NameCommitment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuyRefusal {
    NotListed,
    Early { start: BlockHeight },
    ReleaseDue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ListRefusal {
    #[error("sender is not the owner")]
    NotOwner,
    #[error("name is due for release")]
    ReleaseDue,
    #[error("name is not listed")]
    NotListed,
    #[error("bad auction terms")]
    BadTerms,
}

pub fn listable(terms: &AuctionTerms, height: BlockHeight) -> Result<(), ListRefusal> {
    if !terms.is_valid() {
        return Err(ListRefusal::BadTerms);
    }
    if height > terms.end {
        return Err(ListRefusal::BadTerms);
    }
    if target_time_between(&NETWORK, height, terms.start).as_secs()
        > MAX_TERM_YEARS * JULIAN_YEAR.unsigned_abs()
    {
        return Err(ListRefusal::BadTerms);
    }
    Ok(())
}
