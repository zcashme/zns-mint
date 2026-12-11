//! Requests: what a Treasury memo asks for, its grammar, and the
//! payments that carry it.

use std::collections::HashMap;
use std::str::Split;

use zcash_client_backend::data_api::DecryptedTransaction;
use zcash_client_backend::{decrypt_transaction, TransferType};
use zcash_keys::address::UnifiedAddress;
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

/// The `<name>:<ua>` pair every request names.
pub(crate) fn decode_name_and_ua<P: Parameters>(
    network: &P,
    fields: &mut Split<'_, char>,
) -> Option<(Name, UnifiedAddress)> {
    let name = Name::parse(fields.next()?)?;
    let ua = decode_controller_ua(network, fields.next()?)?;
    Some((name, ua))
}

/// A name request, decoded before authorization.
///
/// Built by the Treasury memo grammar (`Request::decode`); memo bytes
/// stay on that parser. Claims carry a term (`forever` or `<N>y`) and
/// an optional leading access code for a protected name; updates carry `none`,
/// `<N>y`, or `forever`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Create a new registration; the term slot is never empty.
    /// `code` is the leading access-code slot when present (exactly six
    /// ASCII digits); the codeless form stays byte-identical to
    /// `ZNS:claim:<term>:<name>:<ua>`.
    Claim {
        name: Name,
        ua: UnifiedAddress,
        term: Term,
        code: Option<AccessCode>,
    },
    Update {
        name: Name,
        ua: UnifiedAddress,
        term: Term,
    },
    Release {
        name: Name,
        ua: UnifiedAddress,
    },
    /// Alice lists the name she owns, at the t1 she names, once she
    /// returns the challenge.
    List(Listing),
    /// Alice takes her listing down, once she returns the challenge.
    Delist {
        name: Name,
        ua: UnifiedAddress,
    },
    /// Bob asks for a listed name. `ua` is where the buy OTP goes.
    Buy {
        name: Name,
        ua: UnifiedAddress,
    },
}

impl Request {
    /// The name every variant carries.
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

    /// A buy asks for a sale.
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

    /// The requested Unified Address every variant carries.
    pub fn ua(&self) -> &UnifiedAddress {
        match self {
            Request::Claim { ua, .. }
            | Request::Update { ua, .. }
            | Request::Release { ua, .. }
            | Request::Delist { ua, .. }
            | Request::Buy { ua, .. } => ua,
            Request::List(listing) => &listing.ua,
        }
    }

    /// Parses a request memo:
    ///
    /// - `ZNS:claim:<term>:<name>:<ua>`, or with a six-digit access
    ///   code leading: `ZNS:claim:<code>:<term>:<name>:<ua>`
    /// - `ZNS:update:<none | <N>y | forever>:<name>:<ua>`
    /// - `ZNS:release:<name>:<ua>`
    /// - `ZNS:list:<name>:<ua>:<t1>:<price>`
    /// - `ZNS:auction:<name>:<ua>:<t1>:<start>:<min>:<start-block>:<end-block>`
    /// - `ZNS:delist:<name>:<ua>`
    /// - `ZNS:buy:<name>:<ua>`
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
            // Claims may lead with an access code; the discriminator is
            // whether the next field is a term.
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
        // A field left unread refuses the memo.
        fields.next().is_none().then_some(request)
    }
}

/// What a user said to the Treasury, in the shape each consumer takes.
/// Classified once, at block application; the deciding pass resolves.
#[derive(Clone, Debug)]
pub enum MintInbound {
    /// A request decoded from a Treasury memo. A claim, update, or
    /// release goes to the Registry's `authorize_*` family; a list,
    /// delist, or buy is decided at its block.
    Request(Request),
    /// An OTP response — the relay memo returned; the OTP queue reads it.
    Response {
        name: Name,
        ua: UnifiedAddress,
        memo: MemoBytes,
    },
    /// A payment with no parseable message: the deciding pass logs it once and
    /// the sweep keeps the value; the queue names it by its txid.
    Unrecognized,
}

impl MintInbound {
    /// Classifies one Treasury memo: OTP response, request, or
    /// unrecognized payment. Called once per memo, at block application.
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

/// Trial-decrypts the block's Sapling outputs and Ironwood actions sent to
/// the Treasury's external addresses, exposing each `(txid, paid, memo)`.
/// The upstream scanner deliberately drops note plaintexts; request memos
/// arrive through this pass instead.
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

/// Trial-decrypts one transaction's Sapling outputs and Ironwood actions
/// using the Treasury's viewing capability. Intended for mempool
/// transactions, whose memos are not yet available through block scanning;
/// `tip_height` is the chain tip the transaction would follow.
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

/// The Treasury UFVK, keyed as upstream's decryption takes it.
fn treasury_ufvk(treasury_keys: &TreasuryKeys) -> HashMap<AccountId, UnifiedFullViewingKey> {
    HashMap::from([(TREASURY_ACCOUNT, treasury_keys.fvk())])
}

/// The payments to the Treasury's external addresses: Sapling outputs,
/// then Ironwood actions, each in bundle order. Change is not a payment.
fn treasury_payments(
    decrypted: &DecryptedTransaction<Transaction, AccountId>,
) -> Vec<(Zatoshis, MemoBytes)> {
    let mut payments = Vec::new();
    for output in decrypted.sapling_outputs() {
        if output.transfer_type() == TransferType::Incoming {
            payments.push((output.note_value(), output.memo().clone()));
        }
    }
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
