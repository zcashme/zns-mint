use std::str;

use blake2b_simd::Params;
use orchard::note::{ExtractedNoteCommitment, Nullifier};
use time::{Duration, Timestamp};
use transparent::address::TransparentAddress;
use zcash_address::unified::{Address, Container as _, Encoding};
use zcash_client_backend::data_api::WalletRead as _;
use zcash_keys::address::UnifiedAddress;
use zcash_keys::encoding::encode_transparent_address_p;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::value::{Zatoshis, COIN};

pub mod assemble;
pub mod request;

use crate::registry::listing::AuctionTerms;
use crate::registry::Registry;
use crate::wallet::Wallet;
use crate::Network;
use assemble::Confirmation;

pub const MAX_NAME_LEN: usize = 63;
pub const MAX_TERM_YEARS: u64 = 99;
pub const JULIAN_YEAR: i64 = 31_557_600;
pub const NAME_NOTE_PERSONALIZATION: &[u8; 16] = b"ZNS___Name_Notes";
pub const NAME_NOTE_KIND: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
            return None;
        }
        if bytes.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9')) {
            Some(Self(s.to_string()))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn decode_ua<P: Parameters>(network: &P, ua_str: &str) -> Option<Address> {
    let (net, revision, decoded) = Address::decode(ua_str).ok()?;
    if net != network.network_type() || !decoded.metadata_items().is_empty() {
        return None;
    }
    let container = Address::try_from_items(revision, decoded.items_as_parsed().to_vec()).ok()?;
    if !container.encode(&net).eq_ignore_ascii_case(ua_str) {
        return None;
    }
    let ua = UnifiedAddress::try_from(container.clone()).ok()?;
    (ua.unknown().is_empty() && ua.has_orchard()).then_some(container)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Expiry {
    Never,
    At(Timestamp),
}

impl Expiry {
    pub fn field_bytes(&self) -> Vec<u8> {
        match self {
            Expiry::Never => b"none".to_vec(),
            Expiry::At(t) => t.as_seconds().to_string().into_bytes(),
        }
    }

    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "none" => Some(Expiry::Never),
            digits => {
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                if digits.len() > 1 && digits.starts_with('0') {
                    return None;
                }
                let seconds: i64 = digits.parse().ok()?;
                Timestamp::from_seconds(seconds).ok().map(Expiry::At)
            }
        }
    }

    pub fn expired(self, mtp: Timestamp) -> bool {
        match self {
            Expiry::Never => false,
            Expiry::At(t) => mtp >= t,
        }
    }

    pub fn extend(self, term: Term, mtp: Timestamp) -> Option<Self> {
        let extended = match (self, term) {
            (expiry, Term::Existing) => expiry,
            (Expiry::Never, Term::Forever | Term::Years(_)) => return None,
            (Expiry::At(_), Term::Forever) => Expiry::Never,
            (Expiry::At(t), Term::Years(n)) => Expiry::At(t.checked_add(Term::duration(n))?),
        };
        let horizon = mtp
            .checked_add(Term::duration(MAX_TERM_YEARS))
            .expect("the expiry horizon always fits Timestamp");
        match extended {
            Expiry::At(t) if t > horizon => None,
            expiry => Some(expiry),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Term {
    Forever,
    Years(u64),
    Existing,
}

impl Term {
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "forever" => return Some(Self::Forever),
            "none" => return Some(Self::Existing),
            _ => {}
        }
        let years = field.strip_suffix('y')?;
        if years.starts_with('0') || !years.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u64 = years.parse().ok()?;
        (n <= MAX_TERM_YEARS).then_some(Self::Years(n))
    }

    fn duration(years: u64) -> Duration {
        Duration::seconds(years as i64 * JULIAN_YEAR)
    }

    pub fn claim_expiry(self, mtp: Timestamp) -> Option<Expiry> {
        match self {
            Self::Forever => Some(Expiry::Never),
            Self::Years(n) => mtp.checked_add(Self::duration(n)).map(Expiry::At),
            Self::Existing => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameCommitment(ExtractedNoteCommitment);

impl NameCommitment {
    pub fn from_cmx(cmx: ExtractedNoteCommitment) -> Self {
        Self(cmx)
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        ExtractedNoteCommitment::from_bytes(bytes)
            .into_option()
            .map(Self)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameNote {
    Claim {
        name: Name,
        ua: Address,
        expires_at: Expiry,
    },
    Update {
        name: Name,
        ua: Address,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    Release {
        name: Name,
        ua: Address,
        prev: NameCommitment,
    },
    Sale {
        name: Name,
        ua: Address,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    List {
        name: Name,
        ua: Address,
        pay_to: TransparentAddress,
        price: Zatoshis,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    Auction {
        name: Name,
        ua: Address,
        pay_to: TransparentAddress,
        terms: AuctionTerms,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    Delist {
        name: Name,
        ua: Address,
        expires_at: Expiry,
        prev: NameCommitment,
    },
}

impl NameNote {
    pub fn name(&self) -> &Name {
        match self {
            NameNote::Claim { name, .. }
            | NameNote::Update { name, .. }
            | NameNote::Release { name, .. }
            | NameNote::Sale { name, .. }
            | NameNote::List { name, .. }
            | NameNote::Auction { name, .. }
            | NameNote::Delist { name, .. } => name,
        }
    }

    pub fn ua(&self) -> &Address {
        match self {
            NameNote::Claim { ua, .. }
            | NameNote::Update { ua, .. }
            | NameNote::Release { ua, .. }
            | NameNote::Sale { ua, .. }
            | NameNote::List { ua, .. }
            | NameNote::Auction { ua, .. }
            | NameNote::Delist { ua, .. } => ua,
        }
    }

    pub fn expires_at(&self) -> Option<Expiry> {
        match self {
            NameNote::Claim { expires_at, .. }
            | NameNote::Update { expires_at, .. }
            | NameNote::Sale { expires_at, .. }
            | NameNote::List { expires_at, .. }
            | NameNote::Auction { expires_at, .. }
            | NameNote::Delist { expires_at, .. } => Some(*expires_at),
            NameNote::Release { .. } => None,
        }
    }

    pub fn prev(&self) -> Option<NameCommitment> {
        match self {
            NameNote::Claim { .. } => None,
            NameNote::Update { prev, .. }
            | NameNote::Release { prev, .. }
            | NameNote::Sale { prev, .. }
            | NameNote::List { prev, .. }
            | NameNote::Auction { prev, .. }
            | NameNote::Delist { prev, .. } => Some(*prev),
        }
    }

    pub fn encode<P: Parameters>(&self, params: &P) -> [u8; 512] {
        let (verb, listed) = match self {
            NameNote::Claim { .. } => ("claim", String::new()),
            NameNote::Update { .. } => ("update", String::new()),
            NameNote::Release { .. } => ("release", String::new()),
            NameNote::Sale { .. } => ("sale", String::new()),
            NameNote::List { pay_to, price, .. } => (
                "list",
                format!(":{}:{}", encode_transparent_address_p(params, pay_to), {
                    let zats = price.into_u64();
                    if zats.is_multiple_of(COIN) {
                        (zats / COIN).to_string()
                    } else {
                        format!("{}.{:08}", zats / COIN, zats % COIN)
                            .trim_end_matches('0')
                            .to_owned()
                    }
                }),
            ),
            NameNote::Auction { pay_to, terms, .. } => (
                "auction",
                format!(
                    ":{}:{}",
                    encode_transparent_address_p(params, pay_to),
                    terms.encode()
                ),
            ),
            NameNote::Delist { .. } => ("delist", String::new()),
        };
        let expires_field = self.expires_at().unwrap_or(Expiry::Never).field_bytes();
        let memo_string = format!(
            "ZNS:{verb}:{}:{}:{}{listed}:{}",
            self.name().as_str(),
            self.ua().encode(&params.network_type()),
            String::from_utf8(expires_field).unwrap(),
            hex::encode(self.prev_bytes())
        );
        let mut memo = [0u8; 512];
        let bytes = memo_string.as_bytes();
        memo[..bytes.len()].copy_from_slice(bytes);
        memo
    }

    pub fn decode<P: Parameters>(params: &P, memo: &[u8; 512]) -> Option<Self> {
        let end = memo.iter().position(|&b| b == 0).unwrap_or(memo.len());
        if memo[end..].iter().any(|&b| b != 0) {
            return None;
        }
        let memo_str = str::from_utf8(&memo[..end]).ok()?;

        let mut parts: Vec<&str> = memo_str.split(':').collect();
        if parts.len() < 6 || parts[0] != "ZNS" {
            return None;
        }
        let verb = parts[1];
        let listed: Vec<&str> = if matches!(verb, "list" | "auction") {
            parts.drain(5..parts.len() - 1).collect()
        } else {
            Vec::new()
        };
        if parts.len() != 6 {
            return None;
        }

        let name = Name::parse(parts[2])?;
        let ua = decode_ua(params, parts[3])?;
        let expires_at = Expiry::parse(parts[4])?;

        let mut prev_bytes = [0u8; 32];
        if parts[5].len() != 64
            || !parts[5]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        hex::decode_to_slice(parts[5], &mut prev_bytes).ok()?;

        let note = match verb {
            "list" => {
                let [pay_to, price] = listed[..] else {
                    return None;
                };
                if prev_bytes == [0u8; 32] {
                    return None;
                }
                let zcash_keys::address::Address::Transparent(
                    pay_to @ TransparentAddress::PublicKeyHash(_),
                ) = zcash_keys::address::Address::decode(params, pay_to)?
                else {
                    return None;
                };
                let (whole, frac) = price.split_once('.').unwrap_or((price, ""));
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
                let price = Zatoshis::from_u64(
                    whole
                        .parse::<u64>()
                        .ok()?
                        .checked_mul(COIN)?
                        .checked_add(frac_zats)?,
                )
                .ok()?;
                NameNote::List {
                    name,
                    ua,
                    pay_to,
                    price,
                    expires_at,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            "auction" => {
                let [pay_to, ref terms @ ..] = listed[..] else {
                    return None;
                };
                if terms.len() != 4 || prev_bytes == [0u8; 32] {
                    return None;
                }
                let zcash_keys::address::Address::Transparent(
                    pay_to @ TransparentAddress::PublicKeyHash(_),
                ) = zcash_keys::address::Address::decode(params, pay_to)?
                else {
                    return None;
                };
                NameNote::Auction {
                    name,
                    ua,
                    pay_to,
                    terms: AuctionTerms::decode(&mut terms.iter().copied())?,
                    expires_at,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            "delist" => {
                if prev_bytes == [0u8; 32] {
                    return None;
                }
                NameNote::Delist {
                    name,
                    ua,
                    expires_at,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            "claim" => {
                if prev_bytes != [0u8; 32] {
                    return None;
                }
                NameNote::Claim {
                    name,
                    ua,
                    expires_at,
                }
            }
            "update" => {
                if prev_bytes == [0u8; 32] {
                    return None;
                }
                NameNote::Update {
                    name,
                    ua,
                    expires_at,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            "sale" => {
                if prev_bytes == [0u8; 32] {
                    return None;
                }
                NameNote::Sale {
                    name,
                    ua,
                    expires_at,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            "release" => {
                if expires_at != Expiry::Never || prev_bytes == [0u8; 32] {
                    return None;
                }
                NameNote::Release {
                    name,
                    ua,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            _ => return None,
        };

        (note.encode(params).as_slice() == memo).then_some(note)
    }

    pub fn rseed<P: Parameters>(&self, params: &P) -> [u8; 32] {
        let (verb, listed) = match self {
            NameNote::Claim { .. } => ("claim", String::new()),
            NameNote::Update { .. } => ("update", String::new()),
            NameNote::Release { .. } => ("release", String::new()),
            NameNote::Sale { .. } => ("sale", String::new()),
            NameNote::List { pay_to, price, .. } => (
                "list",
                format!(":{}:{}", encode_transparent_address_p(params, pay_to), {
                    let zats = price.into_u64();
                    if zats.is_multiple_of(COIN) {
                        (zats / COIN).to_string()
                    } else {
                        format!("{}.{:08}", zats / COIN, zats % COIN)
                            .trim_end_matches('0')
                            .to_owned()
                    }
                }),
            ),
            NameNote::Auction { pay_to, terms, .. } => (
                "auction",
                format!(
                    ":{}:{}",
                    encode_transparent_address_p(params, pay_to),
                    terms.encode()
                ),
            ),
            NameNote::Delist { .. } => ("delist", String::new()),
        };
        let expires_field = self.expires_at().unwrap_or(Expiry::Never).field_bytes();
        let text = format!(
            "{verb}:{}:{}:{}{listed}",
            self.name().as_str(),
            self.ua().encode(&params.network_type()),
            String::from_utf8(expires_field).unwrap(),
        );
        Params::new()
            .hash_length(32)
            .personal(NAME_NOTE_PERSONALIZATION)
            .to_state()
            .update(&[NAME_NOTE_KIND])
            .update(&(text.len() as u64).to_le_bytes())
            .update(text.as_bytes())
            .update(&self.prev_bytes())
            .finalize()
            .as_bytes()
            .try_into()
            .expect("BLAKE2b-256 output is 32 bytes")
    }

    fn prev_bytes(&self) -> [u8; 32] {
        self.prev().map(|r| r.to_bytes()).unwrap_or([0u8; 32])
    }
}

pub struct DecryptedNameNote {
    pub txid: TxId,
    pub action_index: usize,
    pub cmx: ExtractedNoteCommitment,
    pub nullifier: Nullifier,
    pub payload: NameNote,
}

#[derive(Clone, Debug, Default)]
pub struct NameNoteQueue {
    orders: Vec<(NameNote, BlockHeight, Confirmation)>,
}

fn landed(
    wallet: &Wallet<Network>,
    sent: &[(TxId, NameNote, Confirmation)],
    (note, origin, confirmation): &(NameNote, BlockHeight, Confirmation),
) -> Option<BlockHeight> {
    sent.iter()
        .filter(|(_, sent, confirmed)| sent == note && confirmed == confirmation)
        .filter_map(|(txid, _, _)| wallet.get_tx_height(*txid).ok().flatten())
        .find(|height| height >= origin)
}

impl NameNoteQueue {
    pub fn admit(
        &mut self,
        origin: BlockHeight,
        note: NameNote,
        confirmation: Confirmation,
        wallet: &Wallet<Network>,
        sent: &[(TxId, NameNote, Confirmation)],
    ) -> bool {
        if self.note_pending(note.name(), wallet, sent) {
            return false;
        }
        self.orders.push((note, origin, confirmation));
        true
    }

    pub fn settle(
        &mut self,
        wallet: &Wallet<Network>,
        sent: &[(TxId, NameNote, Confirmation)],
        floor: BlockHeight,
    ) {
        self.orders
            .retain(|order| landed(wallet, sent, order).is_none_or(|height| height > floor));
    }

    pub fn drop_predecessor_spent(
        &mut self,
        registry: &Registry,
        wallet: &Wallet<Network>,
        sent: &[(TxId, NameNote, Confirmation)],
    ) {
        self.orders.retain(|order| {
            let (note, _, _) = order;
            note.prev().is_none()
                || landed(wallet, sent, order).is_some()
                || registry
                    .record(note.name())
                    .is_some_and(|record| Some(record.commitment) == note.prev())
        });
    }

    pub fn rewind_to(&mut self, ancestor: BlockHeight) {
        self.orders.retain(|(_, origin, _)| *origin <= ancestor);
    }

    pub fn note_pending(
        &self,
        name: &Name,
        wallet: &Wallet<Network>,
        sent: &[(TxId, NameNote, Confirmation)],
    ) -> bool {
        self.orders
            .iter()
            .any(|order| order.0.name() == name && landed(wallet, sent, order).is_none())
    }

    pub fn unlanded(
        &self,
        wallet: &Wallet<Network>,
        sent: &[(TxId, NameNote, Confirmation)],
    ) -> Vec<(NameNote, BlockHeight, Confirmation)> {
        self.orders
            .iter()
            .filter(|order| landed(wallet, sent, order).is_none())
            .cloned()
            .collect()
    }

    pub fn holds(&self, held: &NameNote, confirmed: &Confirmation) -> bool {
        self.orders
            .iter()
            .any(|(note, _, confirmation)| note == held && confirmation == confirmed)
    }

    pub fn drop_note(&mut self, dropped: &NameNote) {
        self.orders.retain(|(note, _, _)| note != dropped);
    }
}
