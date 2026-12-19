use transparent::address::TransparentAddress;
use zcash_address::unified;
use zcash_keys::address::Address;
use zcash_protocol::consensus::{target_time_between, BlockHeight, Parameters};
use zcash_protocol::value::Zatoshis;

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
        let terms = Self {
            start_price: decode_zec(fields.next()?)?,
            min_price: decode_zec(fields.next()?)?,
            start: decode_height(fields.next()?)?,
            end: decode_height(fields.next()?)?,
        };
        terms.is_valid().then_some(terms)
    }

    pub(crate) fn encode(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            encode_zec(self.start_price),
            encode_zec(self.min_price),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListRefusal {
    BadTerms,
    Ended,
    TooFarAhead,
}

pub fn listable(terms: &AuctionTerms, height: BlockHeight) -> Result<(), ListRefusal> {
    if !terms.is_valid() {
        return Err(ListRefusal::BadTerms);
    }
    if height > terms.end {
        return Err(ListRefusal::Ended);
    }
    if target_time_between(&NETWORK, height, terms.start).as_secs()
        > MAX_TERM_YEARS * JULIAN_YEAR.unsigned_abs()
    {
        return Err(ListRefusal::TooFarAhead);
    }
    Ok(())
}

pub(crate) fn decode_t1<P: Parameters>(network: &P, text: &str) -> Option<TransparentAddress> {
    match Address::decode(network, text)? {
        Address::Transparent(addr @ TransparentAddress::PublicKeyHash(_)) => Some(addr),
        _ => None,
    }
}

pub(crate) fn decode_zec(text: &str) -> Option<Zatoshis> {
    let (whole, frac) = match text.split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (text, ""),
    };
    if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > 8
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole: u64 = whole.parse().ok()?;
    let frac_zats = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<8}").parse().ok()?
    };
    Zatoshis::from_u64(whole.checked_mul(100_000_000)?.checked_add(frac_zats)?).ok()
}

pub(crate) fn decode_height(text: &str) -> Option<BlockHeight> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse::<u32>().ok().map(BlockHeight::from_u32)
}

pub(crate) fn encode_zec(price: Zatoshis) -> String {
    let zats = price.into_u64();
    let whole = zats / 100_000_000;
    let frac = zats % 100_000_000;
    if frac == 0 {
        return whole.to_string();
    }
    let digits = format!("{frac:08}");
    format!("{whole}.{}", digits.trim_end_matches('0'))
}
