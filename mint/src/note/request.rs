use std::collections::HashMap;
use std::mem;
use std::str::Split;

use transparent::address::TransparentAddress;
use zcash_address::unified;
use zcash_client_backend::data_api::DecryptedTransaction;
use zcash_client_backend::{decrypt_transaction, TransferType};
use zcash_keys::address::Address;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::{Zatoshis, COIN};
use zip32::AccountId;

use super::{decode_controller_ua, Name, Term};
use crate::registry::listing::AuctionTerms;
use crate::registry::protection::AccessCode;
use crate::{treasury, TreasuryKeys, NETWORK, TREASURY_ACCOUNT};

pub(crate) fn decode_name_and_ua<P: Parameters>(
    network: &P,
    fields: &mut Split<'_, char>,
) -> Option<(Name, unified::Address)> {
    let name = Name::parse(fields.next()?)?;
    let ua = decode_controller_ua(network, fields.next()?)?;
    Some((name, ua))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Claim {
        name: Name,
        ua: unified::Address,
        term: Term,
        code: Option<AccessCode>,
    },
    Update {
        name: Name,
        ua: unified::Address,
        term: Term,
    },
    Release {
        name: Name,
        ua: unified::Address,
    },
    List {
        name: Name,
        ua: unified::Address,
        pay_to: TransparentAddress,
        price: Zatoshis,
    },
    Auction {
        name: Name,
        ua: unified::Address,
        pay_to: TransparentAddress,
        terms: AuctionTerms,
    },
    Delist {
        name: Name,
        ua: unified::Address,
    },
    Buy {
        name: Name,
        ua: unified::Address,
    },
}

impl Request {
    pub fn name(&self) -> &Name {
        match self {
            Request::Claim { name, .. }
            | Request::Update { name, .. }
            | Request::Release { name, .. }
            | Request::List { name, .. }
            | Request::Auction { name, .. }
            | Request::Delist { name, .. }
            | Request::Buy { name, .. } => name,
        }
    }

    pub fn ua(&self) -> &unified::Address {
        match self {
            Request::Claim { ua, .. }
            | Request::Update { ua, .. }
            | Request::Release { ua, .. }
            | Request::List { ua, .. }
            | Request::Auction { ua, .. }
            | Request::Delist { ua, .. }
            | Request::Buy { ua, .. } => ua,
        }
    }

    pub fn same_challenge(&self, other: &Request) -> bool {
        match (self, other) {
            (Request::List { .. }, Request::List { .. })
            | (Request::Auction { .. }, Request::Auction { .. }) => self == other,
            _ => {
                mem::discriminant(self) == mem::discriminant(other)
                    && self.name() == other.name()
                    && self.ua() == other.ua()
            }
        }
    }

    pub(crate) fn decode<P: Parameters>(network: &P, memo: &MemoBytes) -> Option<Request> {
        let Memo::Text(text) = Memo::try_from(memo).ok()? else {
            return None;
        };
        let fields = &mut text.split(':');
        if fields.next()? != "ZNS" {
            return None;
        }
        let verb = fields.next()?;
        let request = match verb {
            "claim" => {
                let first = fields.next()?;
                let (code, term) = match Term::parse(first) {
                    Some(term) => (None, term),
                    None => (
                        Some(AccessCode::parse(first)?),
                        Term::parse(fields.next()?)?,
                    ),
                };
                if term == Term::Existing {
                    return None;
                }
                let (name, ua) = decode_name_and_ua(network, fields)?;
                Request::Claim {
                    name,
                    ua,
                    term,
                    code,
                }
            }
            "update" => {
                let term = Term::parse(fields.next()?)?;
                let (name, ua) = decode_name_and_ua(network, fields)?;
                Request::Update { name, ua, term }
            }
            "release" => {
                let (name, ua) = decode_name_and_ua(network, fields)?;
                Request::Release { name, ua }
            }
            "list" => {
                let (name, ua) = decode_name_and_ua(network, fields)?;
                let Address::Transparent(pay_to @ TransparentAddress::PublicKeyHash(_)) =
                    Address::decode(network, fields.next()?)?
                else {
                    return None;
                };
                let price = fields.next()?;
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
                Request::List {
                    name,
                    ua,
                    pay_to,
                    price,
                }
            }
            "auction" => {
                let (name, ua) = decode_name_and_ua(network, fields)?;
                let Address::Transparent(pay_to @ TransparentAddress::PublicKeyHash(_)) =
                    Address::decode(network, fields.next()?)?
                else {
                    return None;
                };
                Request::Auction {
                    name,
                    ua,
                    pay_to,
                    terms: AuctionTerms::decode(fields)?,
                }
            }
            "delist" => {
                let (name, ua) = decode_name_and_ua(network, fields)?;
                Request::Delist { name, ua }
            }
            "buy" => {
                let (name, ua) = decode_name_and_ua(network, fields)?;
                Request::Buy { name, ua }
            }
            _ => return None,
        };
        fields.next().is_none().then_some(request)
    }
}

#[derive(Clone, Debug)]
pub enum MintInbound {
    Request(Request),
    Response {
        name: Name,
        ua: unified::Address,
        memo: MemoBytes,
    },
    Unrecognized,
}

impl MintInbound {
    pub fn decode<P: Parameters>(network: &P, memo: &MemoBytes) -> Self {
        if let Some((_, response)) = treasury::read_response(network, memo) {
            Self::Response {
                name: response.name().clone(),
                ua: response.ua().clone(),
                memo: memo.clone(),
            }
        } else if let Some(request) = Request::decode(network, memo) {
            Self::Request(request)
        } else {
            Self::Unrecognized
        }
    }
}

pub fn decrypt_treasury_memos(
    block: &Block,
    height: BlockHeight,
    treasury_keys: &TreasuryKeys,
) -> Vec<(TxId, Zatoshis, MemoBytes)> {
    let ufvks = treasury_ufvk(treasury_keys);
    let mut memos = Vec::new();
    for tx in block.vtx() {
        let decrypted = decrypt_transaction(&NETWORK, Some(height), None, tx, &ufvks);
        for (paid, memo) in treasury_payments(&decrypted) {
            memos.push((tx.txid(), paid, memo));
        }
    }
    memos
}

pub fn decrypt_treasury_transaction(
    tx: &Transaction,
    tip_height: BlockHeight,
    treasury_keys: &TreasuryKeys,
) -> Vec<(Zatoshis, MemoBytes)> {
    let ufvks = treasury_ufvk(treasury_keys);
    treasury_payments(&decrypt_transaction(
        &NETWORK,
        None,
        Some(tip_height),
        tx,
        &ufvks,
    ))
}

fn treasury_ufvk(treasury_keys: &TreasuryKeys) -> HashMap<AccountId, UnifiedFullViewingKey> {
    HashMap::from([(TREASURY_ACCOUNT, treasury_keys.fvk())])
}

fn treasury_payments(
    decrypted: &DecryptedTransaction<Transaction, AccountId>,
) -> Vec<(Zatoshis, MemoBytes)> {
    let mut payments = Vec::new();
    for output in decrypted.ironwood_outputs() {
        if output.transfer_type() == TransferType::Incoming {
            let (note, _pool) = output.note();
            let paid = Zatoshis::from_u64(note.value().inner())
                .expect("Ironwood note value is validated by consensus");
            payments.push((paid, output.memo().clone()));
        }
    }
    payments
}
