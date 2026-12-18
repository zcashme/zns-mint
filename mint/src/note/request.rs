use std::collections::HashMap;
use std::str::Split;

use zcash_address::unified;
use zcash_client_backend::data_api::DecryptedTransaction;
use zcash_client_backend::{decrypt_transaction, TransferType};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::Zatoshis;
use zip32::AccountId;

use super::{decode_controller_ua, Action, Name, Term};
use crate::registry::listing::{decode_terms, Ask, Listing};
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
    List(Listing),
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
            | Request::Delist { name, .. }
            | Request::Buy { name, .. } => name,
            Request::List(listing) => &listing.name,
        }
    }

    pub fn action(&self) -> Action {
        match self {
            Request::Claim { .. } => Action::Claim,
            Request::Update { .. } => Action::Update,
            Request::Release { .. } => Action::Release,
            Request::List(listing) => match listing.ask {
                Ask::Flat(_) => Action::List,
                Ask::Dutch(_) => Action::Auction,
            },
            Request::Delist { .. } => Action::Delist,
            Request::Buy { .. } => Action::Sale,
        }
    }

    pub fn ua(&self) -> &unified::Address {
        match self {
            Request::Claim { ua, .. }
            | Request::Update { ua, .. }
            | Request::Release { ua, .. }
            | Request::Delist { ua, .. }
            | Request::Buy { ua, .. } => ua,
            Request::List(listing) => &listing.ua,
        }
    }

    pub fn same_challenge(&self, other: &Request) -> bool {
        self.name() == other.name()
            && self.action() == other.action()
            && self.ua() == other.ua()
            && match (self, other) {
                (Request::List(mine), Request::List(theirs)) => {
                    mine.pay_to == theirs.pay_to && mine.ask == theirs.ask
                }
                _ => true,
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
            "list" | "auction" => {
                let (name, ua) = decode_name_and_ua(network, fields)?;
                let (pay_to, ask) = decode_terms(network, Action::parse(verb)?, fields)?;
                Request::List(Listing {
                    name,
                    ua,
                    pay_to,
                    ask,
                })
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
        if let Some((_, name, _, ua, _)) = treasury::read_respond(network, memo) {
            Self::Response {
                name,
                ua,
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
