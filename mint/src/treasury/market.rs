//! The Market: the open buys against listings.

use std::str;

use time::Duration;
use transparent::address::TransparentAddress;
use zcash_primitives::block::Block;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;

use super::{OtpCode, D_OTP};
use crate::mint::{Expiry, Name, NameCommitment, NameNote, Timestamp, UnifiedAddress};
use crate::registry::listing::{encode_zec, BuyTerms};
use crate::registry::Registry;

/// The mint's reply. The verb is `buyotp`, so a wallet cannot read it
/// as an update or release challenge (`ZNS:otp`).
#[derive(Clone, Debug)]
pub struct BuyOtp {
    pub code: OtpCode,
    pub name: Name,
    pub ua: UnifiedAddress,
    /// The frozen auction price and the time the hold ends.
    pub dutch: Option<(Zatoshis, Timestamp)>,
}

impl BuyOtp {
    /// `ZNS:buyotp:<code>:<name>:<ua>`. An auction quote is
    /// `ZNS:dutch:<code>:<name>:<ua>:<price>:<until>`.
    pub fn encode<P: Parameters>(&self, network: &P) -> MemoBytes {
        let otp: String = self.code.digits().into_iter().map(|b| b as char).collect();
        let text = if let Some((price, until)) = self.dutch {
            format!(
                "ZNS:dutch:{otp}:{}:{}:{}:{}",
                self.name.as_str(),
                self.ua.encode(network),
                encode_zec(price),
                until.as_seconds(),
            )
        } else {
            format!(
                "ZNS:buyotp:{otp}:{}:{}",
                self.name.as_str(),
                self.ua.encode(network),
            )
        };
        MemoBytes::from_bytes(text.as_bytes()).expect("a buy quote is shorter than its Name Note")
    }
}

/// Ten minutes. An auction quote stays payable for this long.
pub const D_DUTCH: i64 = 600;

/// The OTP as zatoshis. Code `123456` is `0.00123456` ZEC.
pub fn otp_amount(code: &OtpCode) -> Zatoshis {
    let digits = code.digits();
    let text = str::from_utf8(&digits).expect("digits are ASCII");
    let zats: u64 = text.parse().expect("six digits fit u64");
    Zatoshis::from_u64(zats).expect("a six-digit code is under one ZEC")
}

/// `value - price` equals the OTP amount.
pub fn payment_is_price_plus_otp(value: Zatoshis, price: Zatoshis, code: &OtpCode) -> bool {
    value.into_u64().checked_sub(price.into_u64()) == Some(otp_amount(code).into_u64())
}

fn payment_total(price: Zatoshis, code: &OtpCode) -> Option<u64> {
    price.into_u64().checked_add(otp_amount(code).into_u64())
}

/// Transparent outputs of one block that pay a public-key or script
/// address. The sale compares the address with the one Bob named.
pub fn transparent_payments(block: &Block) -> Vec<(TransparentAddress, Zatoshis)> {
    block
        .vtx()
        .iter()
        .filter_map(|tx| tx.transparent_bundle())
        .flat_map(|bundle| {
            bundle.vout.iter().filter_map(|out| {
                let addr = out.recipient_address()?;
                Some((addr, out.value()))
            })
        })
        .collect()
}

#[derive(Clone)]
enum Phase {
    /// Waiting for a transparent payment that carries the code.
    Paying {
        code: OtpCode,
        pay_to: TransparentAddress,
        price: Zatoshis,
        relayed: bool,
    },
    /// The payment was seen at `height` while `alice` still held the name.
    Paid { height: BlockHeight },
}

#[derive(Clone)]
struct Sale {
    name: Name,
    bob: UnifiedAddress,
    alice: UnifiedAddress,
    /// The live note when the buy opened. A later note ends the sale.
    held: NameCommitment,
    term: Expiry,
    /// The quote is an auction price, frozen for [`D_DUTCH`].
    dutch: bool,
    /// When the quote stops being payable. An auction sale keeps it after
    /// the payment matches, so a later intent can be told the deadline.
    until: Timestamp,
    phase: Phase,
}

/// Why the Market does not open a buy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarketRefusal {
    /// This name already has a buy.
    AlreadyOpen,
    /// An auction sale still reserves the name.
    Held { until: Timestamp },
    /// An open buy already pays this address the same total.
    PaymentTaken,
}

/// The open buys against listings, one per name. A listing is the name's
/// current note in the registry. A buy holds the name: no new listing, no
/// delist, and no update, release, or lifecycle release. A restart or a
/// reorg starts it empty.
#[derive(Default)]
pub struct Market {
    sales: Vec<Sale>,
}

impl Market {
    pub fn new() -> Self {
        Self::default()
    }

    /// Buy OTPs not yet submitted.
    pub fn unrelayed(&self) -> Vec<BuyOtp> {
        self.sales
            .iter()
            .filter_map(|sale| match &sale.phase {
                Phase::Paying {
                    code,
                    price,
                    relayed: false,
                    ..
                } => Some(BuyOtp {
                    code: code.clone(),
                    name: sale.name.clone(),
                    ua: sale.bob.clone(),
                    dutch: sale.dutch.then_some((*price, sale.until)),
                }),
                _ => None,
            })
            .collect()
    }

    /// Every open sale's name.
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.sales.iter().map(|sale| &sale.name)
    }

    /// True when a buy already open pays `pay_to` the same total.
    fn same_payment(&self, pay_to: TransparentAddress, price: Zatoshis, code: &OtpCode) -> bool {
        let Some(total) = payment_total(price, code) else {
            return true;
        };
        self.sales.iter().any(|sale| match &sale.phase {
            Phase::Paying {
                code,
                pay_to: addr,
                price,
                ..
            } => *addr == pay_to && payment_total(*price, code) == Some(total),
            Phase::Paid { .. } => false,
        })
    }

    /// The buy OTP for this name was submitted.
    pub fn relayed(&mut self, name: &Name) {
        for sale in &mut self.sales {
            if sale.name == *name {
                if let Phase::Paying { relayed, .. } = &mut sale.phase {
                    *relayed = true;
                }
            }
        }
    }

    /// A payment counts when it pays the named address, the amount
    /// minus Alice's price is the OTP, the code has not expired, and
    /// `alice` still holds the name.
    pub fn observe(
        &mut self,
        holder: impl Fn(&Name) -> Option<UnifiedAddress>,
        payments: &[(TransparentAddress, Zatoshis)],
        mtp: Timestamp,
        height: BlockHeight,
    ) {
        for sale in &mut self.sales {
            let Phase::Paying {
                code,
                pay_to,
                price,
                ..
            } = &sale.phase
            else {
                continue;
            };
            if mtp >= sale.until {
                continue;
            }
            let still_alice = holder(&sale.name).is_some_and(|ua| ua == sale.alice);
            if !still_alice {
                continue;
            }
            if !payments.iter().any(|(addr, value)| {
                addr == pay_to && payment_is_price_plus_otp(*value, *price, code)
            }) {
                continue;
            }
            sale.phase = Phase::Paid { height };
        }
    }

    /// Drops an unpaid sale whose code has expired.
    pub fn expire(&mut self, mtp: Timestamp) {
        self.sales.retain(|sale| match &sale.phase {
            Phase::Paying { .. } => mtp < sale.until,
            Phase::Paid { .. } => true,
        });
    }

    /// Drops a sale whose captured note is gone. A paid sale whose note is
    /// still that one stays, so the caller can sign it.
    pub fn reconcile(&mut self, registry: &Registry) {
        self.sales.retain(|sale| match registry.record(&sale.name) {
            Some(record) => *record.ua() == sale.alice && record.commitment == sale.held,
            None => false,
        });
    }

    /// On a tip after the payment's block, sign a sale while the captured
    /// note is live. The sale leaves once that note is gone.
    pub fn poll(&mut self, registry: &Registry, tip: BlockHeight) -> Vec<NameNote> {
        let mut notes = Vec::new();
        self.sales.retain_mut(|sale| {
            if !matches!(sale.phase, Phase::Paid { height } if height < tip) {
                return true;
            }
            let Some(record) = registry.record(&sale.name) else {
                return false;
            };
            if *record.ua() == sale.bob
                || *record.ua() != sale.alice
                || record.commitment != sale.held
            {
                return false;
            }
            let Some(note) = registry.sale_transfer(&sale.name, &sale.bob, sale.term, sale.held)
            else {
                return false;
            };
            notes.push(note);
            true
        });
        notes
    }

    /// False while a buy is open on `name`: from its OTP until it expires
    /// unpaid or Bob holds the name.
    pub fn allows_transition(&self, name: &Name) -> bool {
        !self.sales.iter().any(|sale| sale.name == *name)
    }

    /// Refuses while a buy is on `name`. An auction buy holds the name
    /// until its deadline.
    pub fn allows_buy(&self, name: &Name) -> Result<(), MarketRefusal> {
        match self.sales.iter().find(|sale| sale.name == *name) {
            Some(sale) if sale.dutch => Err(MarketRefusal::Held { until: sale.until }),
            Some(_) => Err(MarketRefusal::AlreadyOpen),
            None => Ok(()),
        }
    }

    /// Opens a buy on `terms` and returns the OTP to send Bob.
    pub fn open_buy(
        &mut self,
        name: &Name,
        bob: &UnifiedAddress,
        terms: BuyTerms,
        code: OtpCode,
        mtp: Timestamp,
    ) -> Result<BuyOtp, MarketRefusal> {
        self.allows_buy(name)?;
        if self.same_payment(terms.pay_to, terms.price, &code) {
            return Err(MarketRefusal::PaymentTaken);
        }
        let until = mtp + Duration::seconds(if terms.dutch { D_DUTCH } else { D_OTP });
        self.sales.push(Sale {
            name: name.clone(),
            bob: bob.clone(),
            alice: terms.alice,
            held: terms.held,
            term: terms.term,
            dutch: terms.dutch,
            until,
            phase: Phase::Paying {
                code: code.clone(),
                pay_to: terms.pay_to,
                price: terms.price,
                relayed: false,
            },
        });
        Ok(BuyOtp {
            code,
            name: name.clone(),
            ua: bob.clone(),
            dutch: terms.dutch.then_some((terms.price, until)),
        })
    }
}
