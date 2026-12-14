use std::time::Duration;

use transparent::address::TransparentAddress;
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_protocol::consensus::{target_time_between, BlockHeight, Parameters};
use zcash_protocol::value::Zatoshis;

use crate::note::{Action, Expiry, Name, NameCommitment, JULIAN_YEAR, MAX_TERM_YEARS};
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    Flat(Zatoshis),
    Dutch(AuctionTerms),
}

impl Ask {
    pub fn action(&self) -> Action {
        match self {
            Ask::Flat(_) => Action::List,
            Ask::Dutch(_) => Action::Auction,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    pub name: Name,
    pub ua: UnifiedAddress,
    pub pay_to: TransparentAddress,
    pub ask: Ask,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuyTerms {
    pub alice: UnifiedAddress,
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

pub fn listable(ask: &Ask, height: BlockHeight) -> Result<(), ListRefusal> {
    let Ask::Dutch(terms) = ask else {
        return Ok(());
    };
    if !terms.is_valid() {
        return Err(ListRefusal::BadTerms);
    }
    if height > terms.end {
        return Err(ListRefusal::Ended);
    }
    if target_time_between(&NETWORK, height, terms.start)
        > Duration::from_secs(MAX_TERM_YEARS * JULIAN_YEAR.unsigned_abs())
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

pub(crate) fn decode_terms<'a, P: Parameters>(
    network: &P,
    action: Action,
    fields: &mut impl Iterator<Item = &'a str>,
) -> Option<(TransparentAddress, Ask)> {
    let pay_to = match action {
        Action::List | Action::Auction => decode_t1(network, fields.next()?)?,
        _ => return None,
    };
    let ask = if action.is_list() {
        Ask::Flat(decode_zec(fields.next()?)?)
    } else {
        let terms = AuctionTerms {
            start_price: decode_zec(fields.next()?)?,
            min_price: decode_zec(fields.next()?)?,
            start: decode_height(fields.next()?)?,
            end: decode_height(fields.next()?)?,
        };
        if !terms.is_valid() {
            return None;
        }
        Ask::Dutch(terms)
    };
    Some((pay_to, ask))
}

pub(crate) fn encode_terms<P: Parameters>(
    network: &P,
    pay_to: &TransparentAddress,
    ask: &Ask,
) -> String {
    let t1 = Address::Transparent(*pay_to).encode(network);
    match ask {
        Ask::Flat(price) => format!("{t1}:{}", encode_zec(*price)),
        Ask::Dutch(terms) => format!(
            "{t1}:{}:{}:{}:{}",
            encode_zec(terms.start_price),
            encode_zec(terms.min_price),
            u32::from(terms.start),
            u32::from(terms.end),
        ),
    }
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

#[cfg(test)]
mod probe {
    use super::*;
    #[test]
    fn probe_horizon() {
        let height = BlockHeight::from_u32(3_600_000);
        let zec = |z| Zatoshis::from_u64(z).unwrap();
        let ask = |start: u32| Ask::Dutch(AuctionTerms { start_price: zec(2), min_price: zec(1), start: start.into(), end: (start + 10).into() });
        let max = 99 * 31_557_600 / 25;
        for (label, start) in [("+100 blocks", 3_600_100), ("exactly 99y", 3_600_000 + max), ("99y + 1 block", 3_600_000 + max + 1), ("4 billion", 4_000_000_000)] {
            println!("{label:>14}: {:?}", listable(&ask(start), height));
        }
    }
}
