//! Name Notes: the transition types, their memo codec, and the rseed
//! derivation.

use std::collections::HashMap;
use std::str;

use blake2b_simd::Params;
use orchard::bundle::BundleVersion;
use orchard::keys::Scope;
use orchard::note::{ExtractedNoteCommitment, Nullifier};
use orchard::note_encryption::IronwoodDomain;
use orchard::value::NoteValue;
use time::{Duration, Timestamp};
use zcash_address::unified::{Address, Container as _, Encoding, Revision};
use zcash_client_backend::data_api::DecryptedTransaction;
use zcash_client_backend::{decrypt_transaction, TransferType};
use zcash_keys::address::UnifiedAddress;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::block::Block;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zip32::AccountId;

pub mod assemble;

use crate::registry::listing::{decode_terms, encode_terms, Listing};
use crate::registry::Registry;
use crate::{RegistryKeys, TreasuryKeys, NETWORK, TREASURY_ACCOUNT};

/// A ZcashName
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    /// Attempts to parse a string into a valid ZNS name.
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

/// The longest name a memo accepts.
pub const MAX_NAME_LEN: usize = 63;

/// ZNS action kinds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    /// Point a name to an address
    Claim,
    /// Rebinds a name to a new address
    Update,
    /// Terminates a name's linkage to an address
    Release,
    /// Spends the holder's note and binds the buyer. The name stays live.
    Sale,
    /// Lists the name at a fixed price.
    List,
    /// Removes a listing.
    Delist,
    /// Lists the name at a falling price.
    Auction,
}

impl Action {
    /// Returns the canonical ASCII verb for this action.
    pub const fn as_str(self) -> &'static str {
        match self {
            Action::Claim => "claim",
            Action::Update => "update",
            Action::Release => "release",
            Action::Sale => "sale",
            Action::List => "list",
            Action::Delist => "delist",
            Action::Auction => "auction",
        }
    }

    /// Parses the canonical ASCII verb — the inverse of [`Self::as_str`].
    pub fn parse(verb: &str) -> Option<Self> {
        match verb {
            "claim" => Some(Action::Claim),
            "update" => Some(Action::Update),
            "release" => Some(Action::Release),
            "sale" => Some(Action::Sale),
            "list" => Some(Action::List),
            "delist" => Some(Action::Delist),
            "auction" => Some(Action::Auction),
            _ => None,
        }
    }

    /// True when this action terminates a registration.
    pub const fn is_release(self) -> bool {
        matches!(self, Action::Release)
    }

    /// True when this action creates a fresh registration (spends an
    /// anchor, not a predecessor).
    pub const fn is_claim(self) -> bool {
        matches!(self, Action::Claim)
    }

    /// True when this action rebinds an existing registration to a new
    /// address or term.
    pub const fn is_update(self) -> bool {
        matches!(self, Action::Update)
    }

    /// True when this action hands the name to a buyer.
    pub const fn is_sale(self) -> bool {
        matches!(self, Action::Sale)
    }

    /// True when this action is a list challenge.
    pub const fn is_list(self) -> bool {
        matches!(self, Action::List)
    }

    /// True when this action is a delist challenge.
    pub const fn is_delist(self) -> bool {
        matches!(self, Action::Delist)
    }

    /// True when this action is an auction challenge.
    pub const fn is_auction(self) -> bool {
        matches!(self, Action::Auction)
    }
}

/// A ZNS name-chain commitment: the cmx of a mined Name Note, which its
/// successor names as `prev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameCommitment(ExtractedNoteCommitment);

impl NameCommitment {
    /// Wraps the cmx a Name Note's action published.
    pub fn from_cmx(cmx: ExtractedNoteCommitment) -> Self {
        Self(cmx)
    }

    /// Deserializes from the canonical 32-byte little-endian representation.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        ExtractedNoteCommitment::from_bytes(bytes)
            .into_option()
            .map(Self)
    }

    /// Serializes to the canonical 32-byte little-endian representation.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

/// Decodes a controller UA: known receivers only, at least one shielded.
pub(crate) fn decode_controller_ua<P: Parameters>(
    network: &P,
    ua_str: &str,
) -> Option<UnifiedAddress> {
    let (net, revision, container) = Address::decode(ua_str).ok()?;
    if net != network.network_type()
        || revision != Revision::R0
        || !container.metadata_items().is_empty()
    {
        return None;
    }
    let ua = UnifiedAddress::try_from(container).ok()?;
    (ua.unknown().is_empty() && (ua.has_orchard() || ua.has_sapling())).then_some(ua)
}

/// A Name transition (§3.2), typed so every action carries exactly its
/// legal fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameNote {
    /// Bind `name` to `ua` for `expires_at`; no predecessor exists.
    Claim {
        name: Name,
        ua: UnifiedAddress,
        expires_at: Expiry,
    },
    /// Rebind and/or extend an existing registration. `expires_at` is the
    /// carried-forward (§4.5.3) or extension-resulting expiration.
    Update {
        name: Name,
        ua: UnifiedAddress,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    /// Terminate the registration, retaining the address that was released.
    /// Releases always encode the exact expiry field `none`.
    Release {
        name: Name,
        ua: UnifiedAddress,
        prev: NameCommitment,
    },
    /// Hand the name to a buyer. Spends the holder's note, binds `ua`
    /// for `expires_at`, and leaves the name live.
    Sale {
        name: Name,
        ua: UnifiedAddress,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    /// Put the name up for sale on `listing`'s terms. The owner's UA and
    /// `expires_at` carry forward unchanged.
    List {
        listing: Listing,
        expires_at: Expiry,
        prev: NameCommitment,
    },
    /// Take the name off the market. `ua` and `expires_at` carry forward
    /// unchanged.
    Delist {
        name: Name,
        ua: UnifiedAddress,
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
            | NameNote::Delist { name, .. } => name,
            NameNote::List { listing, .. } => &listing.name,
        }
    }

    pub fn action(&self) -> Action {
        match self {
            NameNote::Claim { .. } => Action::Claim,
            NameNote::Update { .. } => Action::Update,
            NameNote::Release { .. } => Action::Release,
            NameNote::Sale { .. } => Action::Sale,
            NameNote::List { listing, .. } => listing.ask.action(),
            NameNote::Delist { .. } => Action::Delist,
        }
    }

    /// The bound Unified Address, including the address retained by a release.
    pub fn ua(&self) -> &UnifiedAddress {
        match self {
            NameNote::Claim { ua, .. }
            | NameNote::Update { ua, .. }
            | NameNote::Release { ua, .. }
            | NameNote::Sale { ua, .. }
            | NameNote::Delist { ua, .. } => ua,
            NameNote::List { listing, .. } => &listing.ua,
        }
    }

    /// The committed expiration; absent only for a release.
    pub fn expires_at(&self) -> Option<Expiry> {
        match self {
            NameNote::Claim { expires_at, .. }
            | NameNote::Update { expires_at, .. }
            | NameNote::Sale { expires_at, .. }
            | NameNote::List { expires_at, .. }
            | NameNote::Delist { expires_at, .. } => Some(*expires_at),
            NameNote::Release { .. } => None,
        }
    }

    /// The predecessor's cmx, absent only for a claim.
    pub fn prev(&self) -> Option<NameCommitment> {
        match self {
            NameNote::Claim { .. } => None,
            NameNote::Update { prev, .. }
            | NameNote::Release { prev, .. }
            | NameNote::Sale { prev, .. }
            | NameNote::List { prev, .. }
            | NameNote::Delist { prev, .. } => Some(*prev),
        }
    }

    /// A listing's terms as the memo writes them; absent for every other verb.
    fn terms<P: Parameters>(&self, params: &P) -> Option<String> {
        match self {
            NameNote::List { listing, .. } => {
                Some(encode_terms(params, &listing.pay_to, &listing.ask))
            }
            _ => None,
        }
    }

    /// Encodes into the canonical zero-padded 512-byte memo under `params`.
    ///
    /// Total over valid `NameNote`s — the memo always fits, because every
    /// field is validated at construction: `Name::parse` bounds the name,
    /// `decode_controller_ua` bounds the address to known receivers, and
    /// the time crate bounds the expiry. The longest, an auction with a
    /// 63-byte name and a three-receiver UA, is 461 bytes on mainnet and
    /// 468 on regtest.
    pub fn encode<P: Parameters>(&self, params: &P) -> [u8; 512] {
        let memo_string = format!(
            "ZNS:{}:{}",
            self.fields(params),
            hex::encode(self.prev_bytes())
        );
        let mut memo = [0u8; 512];
        let bytes = memo_string.as_bytes();
        memo[..bytes.len()].copy_from_slice(bytes);
        memo
    }

    /// The record as the memo writes it between `ZNS:` and the predecessor:
    /// `verb:name:ua:expiry`, and `:terms` for a list or an auction.
    pub fn fields<P: Parameters>(&self, params: &P) -> String {
        let expires_field = self.expires_at().unwrap_or(Expiry::Never).field_bytes();
        let terms = self
            .terms(params)
            .map(|t| format!(":{t}"))
            .unwrap_or_default();
        format!(
            "{}:{}:{}:{}{}",
            self.action().as_str(),
            self.name().as_str(),
            self.ua().encode(params),
            // `b"none"` or canonical ASCII digits — always UTF-8.
            String::from_utf8(expires_field).unwrap(),
            terms,
        )
    }

    /// The note's rseed, derived from its record (zcashme/zns-mint#480):
    /// BLAKE2b-256, personalization [`NAME_NOTE_PERSONALIZATION`], over
    /// `kind ‖ I2LEOSP64(len(fields)) ‖ fields ‖ prev`.
    pub fn rseed<P: Parameters>(&self, params: &P) -> [u8; 32] {
        name_note_rseed(self.fields(params).as_bytes(), &self.prev_bytes())
    }

    /// The predecessor's 32 bytes, all zero for a claim.
    fn prev_bytes(&self) -> [u8; 32] {
        self.prev().map(|r| r.to_bytes()).unwrap_or([0u8; 32])
    }
}

/// The binding domain of a Name Note's rseed: its BLAKE2b personalization.
pub const NAME_NOTE_PERSONALIZATION: &[u8; 16] = b"ZNS___Name_Notes";

/// The record kind of every Name Note.
pub const NAME_NOTE_KIND: u8 = 0x01;

fn name_note_rseed(fields: &[u8], prev: &[u8; 32]) -> [u8; 32] {
    let mut h = Params::new()
        .hash_length(32)
        .personal(NAME_NOTE_PERSONALIZATION)
        .to_state();
    h.update(&[NAME_NOTE_KIND]);
    h.update(&(fields.len() as u64).to_le_bytes());
    h.update(fields);
    h.update(prev);
    h.finalize()
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 output is 32 bytes")
}

/// The `expires_at` field of a transition: a fixed Unix instant, or the
/// exact ASCII value `none` for a registration without fixed expiration.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Expiry {
    /// The exact ASCII bytes `none`.
    Never,
    /// A Unix timestamp in whole seconds.
    At(Timestamp),
}

impl Expiry {
    /// The canonical memo-field bytes.
    pub fn field_bytes(&self) -> Vec<u8> {
        match self {
            Expiry::Never => b"none".to_vec(),
            Expiry::At(t) => t.as_seconds().to_string().into_bytes(),
        }
    }

    /// Parses the memo field: canonical decimal, or exactly `none`.
    ///
    /// Canonical means digits only — no sign, no leading zeroes (except `0`
    /// itself). Non-canonical spellings are rejected because the raw field
    /// bytes are hashed into the rseed: `1` and `01` are different
    /// transitions with different commitments.
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "none" => Some(Expiry::Never),
            digits => {
                if digits.is_empty()
                    || digits.len() > 20
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                {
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

    /// The §4.5.2 expiration test against canonical-chain MTP.
    /// `Never` never expires.
    pub fn expired(self, mtp: Timestamp) -> bool {
        match self {
            Expiry::Never => false,
            Expiry::At(t) => mtp >= t,
        }
    }

    /// Successor expiry for an update (§4.5.3).
    ///
    /// Years bank from the current expiry, never past `MAX_TERM_YEARS`
    /// ahead of `mtp`. A forever name takes no new term.
    pub fn extend(self, term: Term, mtp: Timestamp) -> Option<Self> {
        let extended = match (self, term) {
            (expiry, Term::Existing) => expiry,
            (Expiry::Never, Term::Forever | Term::Years(_)) => return None,
            (Expiry::At(_), Term::Forever) => Expiry::Never,
            (Expiry::At(t), Term::Years(_)) => t.checked_add(term.duration()).map(Expiry::At)?,
        };
        let horizon = mtp
            .checked_add(Duration::seconds(MAX_TERM_YEARS as i64 * JULIAN_YEAR))
            .expect("the expiry horizon always fits Timestamp");
        match extended {
            Expiry::At(t) if t > horizon => None,
            expiry => Some(expiry),
        }
    }
}

/// A request term: `forever`, whole Julian years 1–99, or `none`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Term {
    /// No fixed expiration.
    Forever,
    /// A term of N whole Julian years.
    Years(u64),
    /// `none`: an update keeps the name's term. A claim can't.
    Existing,
}

/// The longest single term.
pub const MAX_TERM_YEARS: u64 = 99;

/// One Julian year (365.25 days), in seconds: the unit of a term.
pub const JULIAN_YEAR: i64 = 31_557_600;

impl Term {
    /// Parses a term field: `forever`, `none`, or `<N>y` — N is 1–99,
    /// digits only, no leading zero.
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "forever" => return Some(Self::Forever),
            "none" => return Some(Self::Existing),
            _ => {}
        }
        let years = field.strip_suffix('y')?;
        if years.is_empty() || years.starts_with('0') || !years.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let n: u64 = years.parse().ok()?;
        (1..=MAX_TERM_YEARS).contains(&n).then_some(Self::Years(n))
    }

    /// The term as a `time` duration; one year is `JULIAN_YEAR`.
    pub fn duration(self) -> Duration {
        match self {
            Self::Forever | Self::Existing => Duration::ZERO,
            Self::Years(n) => Duration::seconds(n as i64 * JULIAN_YEAR),
        }
    }

    /// Claim expiry: forever is `Expiry::Never`; years extend MTP (§4.5).
    pub fn claim_expiry(self, mtp: Timestamp) -> Option<Expiry> {
        match self {
            Self::Forever => Some(Expiry::Never),
            Self::Years(_) => mtp.checked_add(self.duration()).map(Expiry::At),
            Self::Existing => None,
        }
    }
}

impl NameNote {
    /// Decodes a 512-byte memo into a typed [`NameNote`].
    ///
    /// Accepts exactly the canonical encoding: trailing-zero stripping, the
    /// six-field grammar (a list or an auction puts its terms before the
    /// predecessor), canonical decimal or `none` expiry, 64-char lowercase
    /// hex predecessor, a UA a request could name, action-consistent fields
    /// (release: `none` expiry; claim: zero predecessor; every other verb:
    /// nonzero predecessor),
    /// and a re-encode that reproduces the input byte-for-byte.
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
        let action = Action::parse(parts[1])?;
        let terms = if action.is_list() || action.is_auction() {
            let mut fields = parts.drain(5..parts.len() - 1);
            let terms = decode_terms(params, action, &mut fields)?;
            if fields.next().is_some() {
                return None;
            }
            Some(terms)
        } else {
            None
        };
        if parts.len() != 6 {
            return None;
        }

        let name = Name::parse(parts[2])?;
        let ua = decode_controller_ua(params, parts[3])?;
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

        let note = match action {
            Action::List | Action::Auction => {
                let (pay_to, ask) = terms?;
                if prev_bytes == [0u8; 32] {
                    return None;
                }
                NameNote::List {
                    listing: Listing {
                        name,
                        ua,
                        pay_to,
                        ask,
                    },
                    expires_at,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
            Action::Delist => {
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
            Action::Claim => {
                if prev_bytes != [0u8; 32] {
                    return None;
                }
                NameNote::Claim {
                    name,
                    ua,
                    expires_at,
                }
            }
            Action::Update => {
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
            Action::Sale => {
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
            // A release MUST retain the released UA and encode the exact value
            // `none` for its expiry.
            Action::Release => {
                if expires_at != Expiry::Never || prev_bytes == [0u8; 32] {
                    return None;
                }
                NameNote::Release {
                    name,
                    ua,
                    prev: NameCommitment::from_bytes(&prev_bytes)?,
                }
            }
        };

        (note.encode(params).as_slice() == memo).then_some(note)
    }
}

// ---------------------------------------------------------------------------
// Block scan: Name Note pass
// ---------------------------------------------------------------------------

/// One Name Note from the scan pass, with the facts the Registry needs.
pub struct DecryptedNameNote {
    pub txid: TxId,
    pub action_index: usize,
    /// The action's published note commitment: the note's identity.
    pub cmx: ExtractedNoteCommitment,
    /// The nullifier the note reveals when spent.
    pub nullifier: Nullifier,
    pub payload: NameNote,
}

/// Trial-decrypts the block's Ironwood actions to the Registry address.
///
/// Standard decryption already checks the action's cmx against the note's
/// rseed. A candidate is exposed only if its memo parses as a Name Note and
/// the rseed derived from that record is the note's rseed: the authorship
/// check. Value must be zero and the recipient must be the exact Registry
/// address; anything else is not a Name Note.
pub fn decrypt_name_notes(block: &Block, registry_keys: &RegistryKeys) -> Vec<DecryptedNameNote> {
    let registry_fvk = registry_keys.orchard_fvk();
    let registry_ivk = registry_fvk.to_ivk(Scope::External);
    let registry_recipient = registry_ivk.address_at(0u32);
    let registry_ivk = registry_ivk.prepare();

    let mut candidates = Vec::new();
    for tx in block.vtx() {
        let Some(bundle) = tx.ironwood_bundle() else {
            continue;
        };
        if bundle.bundle_version() != BundleVersion::ironwood_v3()
            || !bundle.flags().outputs_enabled()
        {
            continue;
        }
        for (action_index, action) in bundle.actions().iter().enumerate() {
            let domain = IronwoodDomain::for_action(action);
            let Some((note, recipient, memo)) =
                zcash_note_encryption::try_note_decryption(&domain, &registry_ivk, action)
            else {
                continue;
            };
            let Some(payload) = NameNote::decode(&NETWORK, &memo) else {
                continue;
            };
            if note.rseed().as_bytes() == &payload.rseed(&NETWORK)
                && note.value() == NoteValue::ZERO
                && recipient == registry_recipient
            {
                candidates.push(DecryptedNameNote {
                    txid: tx.txid(),
                    action_index,
                    cmx: *action.cmx(),
                    nullifier: note.nullifier(&registry_fvk),
                    payload,
                });
            }
        }
    }
    candidates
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

// ---------------------------------------------------------------------------
// NameNoteQueue — Name Notes through canonical resolution
// ---------------------------------------------------------------------------

/// An outstanding authorization, a broadcast still inside its expiry
/// window, or the canonical observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameNoteState {
    Authorized,
    /// Submitted. The transaction can confirm up to and including block
    /// `expiry` (ZIP 203).
    Sent {
        expiry: BlockHeight,
    },
    Seen,
}

/// Name Notes remain tracked from authorization through canonical
/// confirmation. Reorgs rewind seen orders; orphaned authorizations are
/// removed by their origin height.
#[derive(Clone, Debug, Default)]
pub struct NameNoteQueue {
    orders: Vec<(NameNote, BlockHeight, NameNoteState)>,
}

impl NameNoteQueue {
    /// Records a decision if no unresolved Name Note already exists for the
    /// name. Admission order decides which transition owns that name; a
    /// confirmed transition no longer reserves it.
    pub fn admit(&mut self, origin: BlockHeight, note: NameNote) -> bool {
        if self.note_pending(note.name()) {
            return false;
        }
        self.orders.push((note, origin, NameNoteState::Authorized));
        true
    }

    /// Marks a note Seen once the chain confirms it.
    pub fn mark_seen(&mut self, registry: &Registry) {
        for (note, origin, state) in &mut self.orders {
            if registry
                .record_history(note.name())
                .iter()
                .any(|record| record.confirmed_height >= *origin && record.note == *note)
            {
                *state = NameNoteState::Seen;
            }
        }
    }

    /// Drops an unseen note whose predecessor another note spent.
    pub fn drop_predecessor_spent(&mut self, registry: &Registry) {
        self.orders.retain(|(note, origin, state)| {
            if *state == NameNoteState::Seen
                || note.action().is_claim()
                || registry
                    .record_history(note.name())
                    .iter()
                    .any(|record| record.confirmed_height >= *origin && record.note == *note)
            {
                return true;
            }
            registry
                .record(note.name())
                .is_some_and(|record| Some(record.commitment) == note.prev())
        });
    }

    /// Reorg: drop orders admitted above the common ancestor and
    /// reauthorize seen orders whose confirmation is gone.
    pub fn rewind_to(&mut self, ancestor: BlockHeight) {
        self.orders.retain(|(_, origin, _)| *origin <= ancestor);
        for (_, _, state) in &mut self.orders {
            if *state == NameNoteState::Seen {
                *state = NameNoteState::Authorized;
            }
        }
    }

    /// Records that `name`'s authorized order was broadcast, valid up to
    /// and including block `expiry`.
    pub fn mark_sent(&mut self, name: &Name, expiry: BlockHeight) {
        let state = self
            .orders
            .iter_mut()
            .find_map(|(note, _, state)| {
                (*state == NameNoteState::Authorized && note.name() == name).then_some(state)
            })
            .expect("FATAL: no authorized order owns this name");
        *state = NameNoteState::Sent { expiry };
    }

    /// Returns a broadcast order to [`NameNoteState::Authorized`] once the
    /// applied tip can no longer mine it. The last valid block is `expiry`
    /// itself (ZIP 203), so the order returns when the tip reaches it.
    pub fn expire_sent(&mut self, tip: BlockHeight) {
        for (_, _, state) in &mut self.orders {
            if let NameNoteState::Sent { expiry } = *state {
                if tip >= expiry {
                    *state = NameNoteState::Authorized;
                }
            }
        }
    }

    /// Whether an unresolved order owns this name. `Seen` orders
    /// remain for reorg tracking but no longer reserve the name.
    pub fn note_pending(&self, name: &Name) -> bool {
        self.orders
            .iter()
            .any(|(note, _, state)| *state != NameNoteState::Seen && note.name() == name)
    }

    /// Outstanding authorized orders, in admission order.
    pub fn authorized_notes(&self) -> Vec<NameNote> {
        self.orders
            .iter()
            .filter(|(_, _, state)| *state == NameNoteState::Authorized)
            .map(|(note, _, _)| note.clone())
            .collect()
    }

    /// The name of every order not yet seen, borrowed. A broadcast order
    /// is included.
    pub fn authorized_names(&self) -> impl Iterator<Item = &Name> {
        self.orders
            .iter()
            .filter(|(_, _, state)| *state != NameNoteState::Seen)
            .map(|(note, _, _)| note.name())
    }

    /// Removes the unresolved order owning this name.
    pub fn drop_note(&mut self, name: &Name) {
        let index = self
            .orders
            .iter()
            .position(|(note, _, state)| *state != NameNoteState::Seen && note.name() == name)
            .expect("FATAL: no unresolved order owns this name");
        self.orders.remove(index);
    }
}
