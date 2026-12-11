//! Shared protocol logic for ZNS minting and wallet operations.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::str::Split;

use orchard::note::Nullifier;
use time::Timestamp;
use transparent::keys::TransparentKeyScope;
use zcash_client_backend::scanning::full::{decrypt_block, scan_block};
use zcash_client_backend::scanning::SpendIdentifiers;
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::Zatoshis;
use zip32::AccountId;

use crate::note::{
    self, decode_controller_ua, decrypt_name_notes, Action, Name, NameCommitment, Term,
};
use crate::registry::listing::{decode_terms, Ask, Listing};
use crate::registry::protection::AccessCode;
use crate::treasury;
use crate::wallet::{Wallet, WalletError};
use crate::zcash::mtp::MtpTracker;
use crate::{registry, MintKeys, Network, NETWORK, REGISTRY_ACCOUNT};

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

// ---------------------------------------------------------------------------
// Block application
// ---------------------------------------------------------------------------

/// Applies one verified canonical successor to every faculty: scan, clock,
/// Registry law, wallet commit, and Treasury decode.
/// Returns Treasury arrivals, which the caller routes, and the block's
/// MTP, the time the law judged it at.
/// Never fetches, never broadcasts.
pub fn apply_block(
    keys: &MintKeys,
    block: Block,
    height: BlockHeight,
    wallet: &mut Wallet<Network>,
    registry: &mut registry::Registry,
    mtp: &mut MtpTracker,
) -> (Vec<(TxId, MintInbound, Zatoshis)>, Timestamp) {
    let cursor = wallet.tip();
    assert_eq!(
        height,
        cursor.block_height() + 1,
        "FATAL: block height does not follow the applied cursor"
    );
    assert_eq!(
        block.header().prev_block,
        cursor.block_hash(),
        "FATAL: fetched block does not continue the applied cursor"
    );

    let block_mtp = mtp
        .admit(height, block.header().time)
        .unwrap_or_else(|reason| panic!("FATAL: {reason} at height {}", u32::from(height)));
    let candidates = decrypt_name_notes(&block, &keys.registry);
    let treasury_memos = note::decrypt_treasury_memos(&block, height, &keys.treasury);

    let (header, batches) = decrypt_block(&NETWORK, block, wallet.scanning_keys());
    let spend_identifiers = SpendIdentifiers::unspent(wallet)
        .expect("FATAL: wallet could not expose its unspent nullifiers");
    let scanned = scan_block(
        &NETWORK,
        height,
        &header,
        batches,
        wallet.scanning_keys(),
        &spend_identifiers,
        Some(&cursor),
        |_| Ok::<Option<(AccountId, Option<TransparentKeyScope>)>, Infallible>(None),
    )
    .expect("FATAL: a canonical block failed deterministic wallet scanning");

    // The confirmation pass: the scanner's transactions in block order.
    // Two claims for one name in the same block: the lower vtx is
    // offered first and wins. The loser's payment is not returned.
    // Sequencing is here; the law is the Registry's.
    let mut notes_by_tx: BTreeMap<TxId, Vec<usize>> = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        notes_by_tx.entry(candidate.txid).or_default().push(index);
    }
    for notes in notes_by_tx.values_mut() {
        notes.sort_by_key(|index| candidates[*index].action_index);
    }

    for wtx in scanned.transactions() {
        let txid = wtx.txid();
        let nfs: Vec<Nullifier> = wtx
            .ironwood_spends()
            .iter()
            .map(|spend| *spend.nf())
            .collect();
        let registry_outputs: Vec<_> = wtx
            .ironwood_outputs()
            .iter()
            .filter(|output| *output.account_id() == REGISTRY_ACCOUNT)
            .collect();

        // A keygen-shaped transaction fills the pool's empty slots. A
        // claim's successor enters through `accept_claim`.
        let name_notes = notes_by_tx.get(&txid).map(Vec::len).unwrap_or(0);
        let ceremony: Vec<_> = registry_outputs
            .iter()
            .filter(|output| output.note().0.value().inner() == 0)
            .filter_map(|output| output.nf().copied())
            .collect();
        if registry::is_ceremony_fill(ceremony.len(), name_notes) {
            registry.adopt_anchors(height, ceremony);
        }

        let notes: &[usize] = notes_by_tx.get(&txid).map(Vec::as_slice).unwrap_or(&[]);
        match notes {
            [index] => {
                let candidate = &candidates[*index];
                if candidate.payload.action().is_claim() {
                    // The successor anchor: besides its Name Note, a backed
                    // claim creates exactly one zero-value Registry output.
                    let others: Vec<_> = registry_outputs
                        .iter()
                        .filter(|output| output.index() != candidate.action_index)
                        .collect();
                    let successor = match others.as_slice() {
                        [only] if only.note().0.value().inner() == 0 => only.nf().copied(),
                        _ => None,
                    };
                    registry.accept_claim(
                        &candidate.payload,
                        NameCommitment::from_cmx(candidate.cmx),
                        candidate.nullifier,
                        successor,
                        &nfs,
                        height,
                    );
                } else {
                    registry.accept_transition(
                        &candidate.payload,
                        NameCommitment::from_cmx(candidate.cmx),
                        candidate.nullifier,
                        &nfs,
                        height,
                    );
                }
            }
            _ => registry.follow_spends(&nfs, height),
        }
    }

    if let Err(error) = wallet.put_blocks_after(&cursor, vec![scanned]) {
        match error {
            WalletError::UnexpectedOrchardReceive => {
                panic!("FATAL: ordinary-Orchard receive — consensus violation or key compromise")
            }
            error => panic!("FATAL: wallet block commit failed: {error}"),
        }
    }
    // The scanner drops note plaintexts, so Treasury memos decode
    // here, once per block, into arrivals; the block remains the
    // durable record. Decisions belong to the run loop. The mempool
    // quick path reads the same memos earlier and ephemerally; it
    // records nothing — this pass stays the only intake.
    let arrivals = treasury_memos
        .into_iter()
        .map(|(txid, paid, memo)| (txid, MintInbound::decode(&NETWORK, &memo), paid))
        .collect();
    let applied_tip = wallet.tip();
    tracing::debug!(
        height = u32::from(applied_tip.block_height()),
        hash = %applied_tip.block_hash(),
        "canonical block applied"
    );
    (arrivals, block_mtp)
}
