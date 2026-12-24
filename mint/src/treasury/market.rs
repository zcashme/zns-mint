use std::str;

use time::{Duration, Timestamp};
use transparent::address::TransparentAddress;
use zcash_address::unified::{self, Encoding as _};
use zcash_primitives::block::Block;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::{Zatoshis, COIN};

use super::{OtpCode, D_OTP};
use crate::note::assemble::Confirmation;
use crate::note::{Expiry, Name, NameCommitment, NameNote};
use crate::registry::listing::BuyTerms;
use crate::registry::Registry;

#[derive(Clone, Debug)]
pub struct BuyOtp {
    pub code: OtpCode,
    pub name: Name,
    pub ua: unified::Address,
    pub dutch: Option<(Zatoshis, Timestamp)>,
}

impl BuyOtp {
    pub fn encode<P: Parameters>(&self, network: &P) -> MemoBytes {
        let otp: String = self.code.digits().into_iter().map(|b| b as char).collect();
        let text = if let Some((price, until)) = self.dutch {
            let zats = price.into_u64();
            let price = if zats.is_multiple_of(COIN) {
                (zats / COIN).to_string()
            } else {
                format!("{}.{:08}", zats / COIN, zats % COIN)
                    .trim_end_matches('0')
                    .to_owned()
            };
            format!(
                "ZNS:dutch:{otp}:{}:{}:{price}:{}",
                self.name.as_str(),
                self.ua.encode(&network.network_type()),
                until.as_seconds(),
            )
        } else {
            format!(
                "ZNS:buyotp:{otp}:{}:{}",
                self.name.as_str(),
                self.ua.encode(&network.network_type()),
            )
        };
        MemoBytes::from_bytes(text.as_bytes()).expect("a buy quote is shorter than its Name Note")
    }
}

pub const D_DUTCH: i64 = 600;

pub fn otp_amount(code: &OtpCode) -> Zatoshis {
    let digits = code.digits();
    let text = str::from_utf8(&digits).expect("digits are ASCII");
    let zats: u64 = text.parse().expect("six digits fit u64");
    Zatoshis::from_u64(zats).expect("a six-digit code is under one ZEC")
}

pub fn payment_is_price_plus_otp(value: Zatoshis, price: Zatoshis, code: &OtpCode) -> bool {
    value.into_u64().checked_sub(price.into_u64()) == Some(otp_amount(code).into_u64())
}

fn payment_total(price: Zatoshis, code: &OtpCode) -> Option<u64> {
    price.into_u64().checked_add(otp_amount(code).into_u64())
}

pub fn transparent_payments(block: &Block) -> Vec<(TransparentAddress, Zatoshis)> {
    block
        .vtx()
        .iter()
        .filter_map(|tx| tx.transparent_bundle())
        .flat_map(|bundle| {
            bundle.vout().iter().filter_map(|out| {
                let addr = out.recipient_address()?;
                Some((addr, out.value()))
            })
        })
        .collect()
}

#[derive(Clone)]
struct Sale {
    name: Name,
    buyer: unified::Address,
    seller: unified::Address,
    held: NameCommitment,
    term: Expiry,
    dutch: bool,
    until: Timestamp,
    code: OtpCode,
    pay_to: TransparentAddress,
    price: Zatoshis,
    request: TxId,
    paid_at: Option<BlockHeight>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarketRefusal {
    AlreadyOpen,
    Held { until: Timestamp },
    HeldByYou { until: Timestamp },
    Sold,
    PaymentTaken,
}

#[derive(Default)]
pub struct Market {
    sales: Vec<Sale>,
}

impl Market {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn codes(&self) -> Vec<BuyOtp> {
        self.sales
            .iter()
            .filter(|sale| sale.paid_at.is_none())
            .map(|sale| BuyOtp {
                code: sale.code.clone(),
                name: sale.name.clone(),
                ua: sale.buyer.clone(),
                dutch: sale.dutch.then_some((sale.price, sale.until)),
            })
            .collect()
    }

    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.sales.iter().map(|sale| &sale.name)
    }

    fn same_payment(&self, pay_to: TransparentAddress, price: Zatoshis, code: &OtpCode) -> bool {
        let Some(total) = payment_total(price, code) else {
            return true;
        };
        self.sales.iter().any(|sale| {
            sale.paid_at.is_none()
                && sale.pay_to == pay_to
                && payment_total(sale.price, &sale.code) == Some(total)
        })
    }

    pub fn observe(
        &mut self,
        holder: impl Fn(&Name) -> Option<unified::Address>,
        payments: &[(TransparentAddress, Zatoshis)],
        mtp: Timestamp,
        height: BlockHeight,
    ) {
        for sale in &mut self.sales {
            if sale.paid_at.is_some() || mtp >= sale.until {
                continue;
            }
            let still_seller = holder(&sale.name).is_some_and(|ua| ua == sale.seller);
            if !still_seller {
                continue;
            }
            if !payments.iter().any(|(addr, value)| {
                *addr == sale.pay_to && payment_is_price_plus_otp(*value, sale.price, &sale.code)
            }) {
                continue;
            }
            sale.paid_at = Some(height);
        }
    }

    pub fn expire(&mut self, mtp: Timestamp) {
        self.sales
            .retain(|sale| sale.paid_at.is_some() || mtp < sale.until);
    }

    pub fn reconcile(&mut self, registry: &Registry) {
        self.sales.retain(|sale| match registry.record(&sale.name) {
            Some(record) => *record.ua() == sale.seller && record.commitment == sale.held,
            None => false,
        });
    }

    pub fn poll(
        &self,
        registry: &Registry,
        tip: BlockHeight,
    ) -> Vec<(NameNote, BlockHeight, Confirmation)> {
        self.sales
            .iter()
            .filter_map(|sale| {
                let paid_at = sale.paid_at.filter(|height| *height < tip)?;
                let note = registry.sale_transfer(&sale.name, &sale.buyer, sale.term, sale.held)?;
                let confirmation = Confirmation::sold(&note, sale.request, sale.price);
                Some((note, paid_at, confirmation))
            })
            .collect()
    }

    pub fn rewind_to(&mut self, ancestor: BlockHeight) {
        self.sales
            .retain(|sale| sale.paid_at.is_some_and(|height| height <= ancestor));
    }

    pub fn allows_transition(&self, name: &Name) -> bool {
        !self.sales.iter().any(|sale| sale.name == *name)
    }

    pub fn allows_buy(&self, name: &Name, buyer: &unified::Address) -> Result<(), MarketRefusal> {
        match self.sales.iter().find(|sale| sale.name == *name) {
            Some(sale) if sale.dutch && sale.paid_at.is_some() => Err(MarketRefusal::Sold),
            Some(sale) if sale.dutch && sale.buyer == *buyer => {
                Err(MarketRefusal::HeldByYou { until: sale.until })
            }
            Some(sale) if sale.dutch => Err(MarketRefusal::Held { until: sale.until }),
            Some(_) => Err(MarketRefusal::AlreadyOpen),
            None => Ok(()),
        }
    }

    pub fn open_buy(
        &mut self,
        name: &Name,
        buyer: &unified::Address,
        request: TxId,
        terms: BuyTerms,
        code: OtpCode,
        mtp: Timestamp,
    ) -> Result<BuyOtp, MarketRefusal> {
        self.allows_buy(name, buyer)?;
        if self.same_payment(terms.pay_to, terms.price, &code) {
            return Err(MarketRefusal::PaymentTaken);
        }
        let until = mtp + Duration::seconds(if terms.dutch { D_DUTCH } else { D_OTP });
        self.sales.push(Sale {
            name: name.clone(),
            buyer: buyer.clone(),
            seller: terms.seller,
            held: terms.held,
            term: terms.term,
            dutch: terms.dutch,
            until,
            code: code.clone(),
            pay_to: terms.pay_to,
            price: terms.price,
            request,
            paid_at: None,
        });
        Ok(BuyOtp {
            code,
            name: name.clone(),
            ua: buyer.clone(),
            dutch: terms.dutch.then_some((terms.price, until)),
        })
    }
}
