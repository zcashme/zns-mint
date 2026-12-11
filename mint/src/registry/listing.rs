//! A listing: what a list note says about a name on sale.

use transparent::address::TransparentAddress;
use zcash_keys::address::Address;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::value::Zatoshis;

use crate::mint::{Action, Name, NameCommitment, UnifiedAddress};
use crate::note::Expiry;

/// An auction's terms. The start block quotes `start_price`. The end
/// block quotes `min_price` and is the last block that sells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuctionTerms {
    pub start_price: Zatoshis,
    pub min_price: Zatoshis,
    pub start: BlockHeight,
    pub end: BlockHeight,
}

impl AuctionTerms {
    /// The end is after the start, and the price falls.
    pub fn is_valid(&self) -> bool {
        self.end > self.start && self.start_price > self.min_price
    }

    /// Whole-zatoshis fall. A height outside the span has no price.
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

/// What the buyer pays. A flat price is the listing. An auction price is
/// the price of the block his intent is mined in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    Flat(Zatoshis),
    Dutch(AuctionTerms),
}

impl Ask {
    /// The verb a listing with this ask is written under.
    pub fn action(&self) -> Action {
        match self {
            Ask::Flat(_) => Action::List,
            Ask::Dutch(_) => Action::Auction,
        }
    }
}

/// One listing per name: the terms of its current list note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    pub name: Name,
    pub ua: UnifiedAddress,
    pub pay_to: TransparentAddress,
    pub ask: Ask,
}

/// What a buy takes from the chain: Alice's listing quoted at the
/// intent's block, and the live note the sale replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuyTerms {
    pub alice: UnifiedAddress,
    pub pay_to: TransparentAddress,
    pub price: Zatoshis,
    /// The price is an auction quote.
    pub dutch: bool,
    pub term: Expiry,
    pub held: NameCommitment,
}

/// Why the registry refuses a buy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuyRefusal {
    /// The name has no listing.
    NotListed,
    /// The auction has not reached its start block.
    Early { start: BlockHeight },
    /// The purchased term has passed.
    ReleaseDue,
}

/// Why an ask cannot be listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListRefusal {
    /// The end is not after the start, or the price does not fall.
    BadTerms,
    /// This block is after the auction's end block.
    Ended,
}

/// An auction lists through its end block. A later height quotes no price.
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
    Ok(())
}

/// A public-key-hash transparent address on this network. TEX and
/// script-hash addresses are not payment destinations for a sale.
pub(crate) fn decode_t1<P: Parameters>(network: &P, text: &str) -> Option<TransparentAddress> {
    match Address::decode(network, text)? {
        Address::Transparent(addr @ TransparentAddress::PublicKeyHash(_)) => Some(addr),
        _ => None,
    }
}

/// ZEC with at most eight decimal places, as zatoshis.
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

/// A block height written as a decimal. A leading zero is refused.
pub(crate) fn decode_height(text: &str) -> Option<BlockHeight> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse::<u32>().ok().map(BlockHeight::from_u32)
}

/// The fields after the UA in a list or an auction: `<t1>:<price>`, or
/// `<t1>:<start>:<min>:<start-block>:<end-block>`. Any other verb has none.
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

/// The inverse of [`decode_terms`].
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

/// `price` as ZEC text that [`decode_zec`] accepts. Whole zatoshis
/// stay an integer. A fraction drops trailing zeros.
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
