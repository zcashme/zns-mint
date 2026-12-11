//! The name-chain state machine and transition authorization.

pub mod listing;
pub mod protection;

mod anchor_pool;

use anchor_pool::AnchorPool;

pub use anchor_pool::{is_ceremony_fill, ANCHOR_POOL_SIZE};
use listing::{listable, Ask, BuyRefusal, BuyTerms, Listing};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use orchard::note::Nullifier;
use time::Timestamp;
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::consensus::BlockHeight;

use crate::note::request::Request;
use crate::note::{Action, DecryptedNameNote, Expiry, Name, NameCommitment, NameNote, Term};

// ---------------------------------------------------------------------------
// NameRecord — a confirmed state in one name's chain
// ---------------------------------------------------------------------------

/// One confirmed state in a name's chain: the note that set it, and what
/// the chain says about that note.
#[derive(Clone, PartialEq, Eq)]
pub struct NameRecord {
    pub note: NameNote,
    pub commitment: NameCommitment,
    pub confirmed_height: BlockHeight,
    pub predecessor_nullifier: Nullifier,
}

impl NameRecord {
    pub fn name(&self) -> &Name {
        self.note.name()
    }

    pub fn action(&self) -> Action {
        self.note.action()
    }

    /// The bound address, or the released one.
    pub fn ua(&self) -> &UnifiedAddress {
        self.note.ua()
    }

    /// The purchased term. A release has none, and reads as `Never`.
    pub fn expires_at(&self) -> Expiry {
        self.note.expires_at().unwrap_or(Expiry::Never)
    }

    /// The terms when this note is a list or an auction.
    pub fn listing(&self) -> Option<&Listing> {
        match &self.note {
            NameNote::List { listing, .. } => Some(listing),
            _ => None,
        }
    }

    /// The §4.5.2 term test: the purchased term has lapsed at `mtp`.
    pub fn is_release_due(&self, mtp: Timestamp) -> bool {
        self.expires_at().expired(mtp)
    }

    /// The name's state as of `note` taking effect at `confirmed_height`:
    /// `commitment` = the cmx its action published, `spent` = the
    /// nullifier it will reveal when next spent.
    fn create(
        note: &NameNote,
        commitment: NameCommitment,
        spent: Nullifier,
        confirmed_height: BlockHeight,
    ) -> Self {
        Self {
            note: note.clone(),
            commitment,
            confirmed_height,
            predecessor_nullifier: spent,
        }
    }

    /// The term is live at `mtp_now`, and the trigger is newer than
    /// this record.
    fn is_challengeable(&self, trigger_height: BlockHeight, mtp_now: Timestamp) -> bool {
        !self.is_release_due(mtp_now) && trigger_height > self.confirmed_height
    }

    /// Whether this record allows a challenge for `request` at
    /// `trigger_height` and `mtp_now`.
    pub fn allows_challenge(
        &self,
        request: &Request,
        trigger_height: BlockHeight,
        mtp_now: Timestamp,
    ) -> bool {
        if !self.is_challengeable(trigger_height, mtp_now) {
            return false;
        }
        match request {
            Request::Update { term, .. } => {
                !(self.expires_at() == Expiry::Never && *term != Term::Existing)
            }
            Request::Release { ua, .. }
            | Request::Delist { ua, .. }
            | Request::List(Listing { ua, .. }) => ua == self.ua(),
            Request::Claim { .. } | Request::Buy { .. } => false,
        }
    }

    /// This record's nullifier, when `note` still names this exact
    /// state.
    pub fn nullifier(&self, note: &NameNote) -> Option<Nullifier> {
        (Some(self.commitment) == note.prev()).then_some(self.predecessor_nullifier)
    }
}

impl fmt::Debug for NameRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameRecord")
            .field("note", &self.note)
            .field("commitment", &self.commitment)
            .field("confirmed_height", &self.confirmed_height)
            .field("predecessor_nullifier", &self.predecessor_nullifier)
            .finish()
    }
}

/// A list or a delist changes neither the owner nor the term: it repeats
/// both from `record`. A sale spends a list note and repeats its term.
fn carries_forward(note: &NameNote, record: &NameRecord) -> bool {
    match note {
        NameNote::List {
            listing,
            expires_at,
            ..
        } => *expires_at == record.expires_at() && listing.ua == *record.ua(),
        NameNote::Delist { ua, expires_at, .. } => {
            *expires_at == record.expires_at() && ua == record.ua()
        }
        NameNote::Sale { expires_at, .. } => {
            *expires_at == record.expires_at() && record.listing().is_some()
        }
        _ => true,
    }
}

/// A Registry-account output of one transaction, as the block scan saw it.
pub struct RegistryOutput {
    /// The output's action index in its bundle.
    pub index: usize,
    /// The note's value, in zatoshis.
    pub value: u64,
    /// The nullifier the note reveals when spent, where the scan derived it.
    pub nullifier: Option<Nullifier>,
}

// ---------------------------------------------------------------------------
// Registry — tip records, per-name chains, and anchor lineage
// ---------------------------------------------------------------------------

/// Name ownership and history, and the anchor lineage pool. A name's
/// listing is its current list note.
#[derive(Default)]
pub struct Registry {
    /// Names that are live at the applied tip. Released names are absent.
    records: BTreeMap<Name, NameRecord>,
    /// All confirmed records for each name, in canonical application order.
    history: BTreeMap<Name, Vec<NameRecord>>,
    anchors: AnchorPool,
}

impl Registry {
    /// Empty state; boot sync adopts the ceremony's anchor pool.
    pub fn new() -> Self {
        Self::default()
    }

    /// The listing on the name's current note. Any later note ends it,
    /// and an auction past its end block quotes no price.
    pub fn listing(&self, name: &Name) -> Option<&Listing> {
        self.record(name)?.listing()
    }

    /// The buy law: the name is listed, an auction has started and quotes
    /// a price for an intent in `height`, and the term is live at `mtp`.
    /// The terms are the listing's and the live note's.
    pub fn authorize_buy(
        &self,
        name: &Name,
        height: BlockHeight,
        mtp: Timestamp,
    ) -> Result<BuyTerms, BuyRefusal> {
        let record = self.record(name).ok_or(BuyRefusal::NotListed)?;
        let listing = record.listing().ok_or(BuyRefusal::NotListed)?;
        let (price, dutch) = match &listing.ask {
            Ask::Flat(price) => (*price, false),
            Ask::Dutch(terms) => {
                if height < terms.start {
                    return Err(BuyRefusal::Early { start: terms.start });
                }
                let price = terms.price_at(height).ok_or(BuyRefusal::NotListed)?;
                (price, true)
            }
        };
        if record.is_release_due(mtp) {
            return Err(BuyRefusal::ReleaseDue);
        }
        Ok(BuyTerms {
            alice: listing.ua.clone(),
            pay_to: listing.pay_to,
            price,
            dutch,
            term: record.expires_at(),
            held: record.commitment,
        })
    }

    /// The list law: the owner lists at the t1 she names, on terms still
    /// listable at `height`, before the term ends. The note carries her UA and
    /// term forward. `None` means unlawful.
    pub fn authorize_list(
        &self,
        listing: &Listing,
        mtp: Timestamp,
        height: BlockHeight,
    ) -> Option<NameNote> {
        let record = self.record(&listing.name)?;
        if record.is_release_due(mtp)
            || listing.ua != *record.ua()
            || listable(&listing.ask, height).is_err()
        {
            return None;
        }
        Some(NameNote::List {
            listing: listing.clone(),
            expires_at: record.expires_at(),
            prev: record.commitment,
        })
    }

    /// The delist law: the owner takes down a listing before the term
    /// ends. `None` means unlawful.
    pub fn authorize_delist(
        &self,
        name: &Name,
        ua: &UnifiedAddress,
        mtp: Timestamp,
    ) -> Option<NameNote> {
        let record = self.record(name)?;
        if record.is_release_due(mtp) || record.ua() != ua || record.listing().is_none() {
            return None;
        }
        Some(NameNote::Delist {
            name: name.clone(),
            ua: ua.clone(),
            expires_at: record.expires_at(),
            prev: record.commitment,
        })
    }

    /// The claim law. `None` means unlawful.
    pub fn authorize_claim(
        &self,
        name: Name,
        ua: UnifiedAddress,
        term: Term,
        mtp: Timestamp,
    ) -> Option<NameNote> {
        if !self.is_available(&name) {
            return None;
        }
        let expires_at = term.claim_expiry(mtp)?;
        Some(NameNote::Claim {
            name,
            ua,
            expires_at,
        })
    }

    /// The update law: action, term. `None` means unlawful.
    ///
    /// The purchased term is read at `mtp`, the MTP of the block holding
    /// the response.
    pub fn authorize_update(
        &self,
        name: &Name,
        ua: &UnifiedAddress,
        term: Term,
        mtp: Timestamp,
    ) -> Option<NameNote> {
        let record = self.record(name)?;
        if record.is_release_due(mtp) {
            return None;
        }
        let expires_at = record.expires_at().extend(term, mtp)?;
        Some(NameNote::Update {
            name: name.clone(),
            ua: ua.clone(),
            expires_at,
            prev: record.commitment,
        })
    }

    /// The release law: action, UA. `None` means unlawful.
    pub fn authorize_release(&self, name: &Name, ua: &UnifiedAddress) -> Option<NameNote> {
        let record = self.record(name)?;
        if record.ua() != ua {
            return None;
        }
        Some(NameNote::Release {
            name: name.clone(),
            ua: ua.clone(),
            prev: record.commitment,
        })
    }

    /// The note a sale signs. It spends the name's list note and binds
    /// `bob` for the term the sale captured, while `held` is still that
    /// note. The name stays live.
    pub fn sale_transfer(
        &self,
        name: &Name,
        bob: &UnifiedAddress,
        expires_at: Expiry,
        held: NameCommitment,
    ) -> Option<NameNote> {
        let record = self.record(name)?;
        if record.commitment != held || record.listing().is_none() {
            return None;
        }
        Some(NameNote::Sale {
            name: name.clone(),
            ua: bob.clone(),
            expires_at,
            prev: record.commitment,
        })
    }

    /// The record for a name at the applied tip. Released names are absent.
    pub fn record(&self, name: &Name) -> Option<&NameRecord> {
        self.records.get(name)
    }

    /// The confirmed record chain for a name, oldest first.
    pub fn record_history(&self, name: &Name) -> &[NameRecord] {
        self.history.get(name).map_or(&[], Vec::as_slice)
    }

    /// Whether the name has no record in the applied-tip registry.
    pub fn is_available(&self, name: &Name) -> bool {
        self.record(name).is_none()
    }

    /// The §4.5.2 clock, swept: every live name whose purchased term has
    /// passed at `mtp`, with the release note it is owed. Idempotent per
    /// tip.
    pub fn releases_due(&self, mtp: Timestamp) -> impl Iterator<Item = (Name, NameNote)> + '_ {
        self.records
            .iter()
            .filter(move |(_, record)| record.is_release_due(mtp))
            .map(move |(name, record)| {
                (
                    name.clone(),
                    NameNote::Release {
                        name: name.clone(),
                        ua: record.ua().clone(),
                        prev: record.commitment,
                    },
                )
            })
    }

    /// Applies one confirmed transaction: the nullifiers it spent, its
    /// Registry outputs, and the Name Notes found in it.
    pub fn apply_transaction(
        &mut self,
        height: BlockHeight,
        nfs: &[Nullifier],
        outputs: &[RegistryOutput],
        notes: &[&DecryptedNameNote],
    ) {
        // A keygen-shaped transaction fills the pool's empty slots. A
        // claim's successor enters through `accept_claim`.
        let ceremony: Vec<_> = outputs
            .iter()
            .filter(|output| output.value == 0)
            .filter_map(|output| output.nullifier)
            .collect();
        if is_ceremony_fill(ceremony.len(), notes.len()) {
            self.anchors.adopt(height, ceremony);
        }

        let [candidate] = notes else {
            self.follow_spends(nfs, height);
            return;
        };
        let commitment = NameCommitment::from_cmx(candidate.cmx);
        match &candidate.payload {
            note @ NameNote::Claim { .. } => {
                // The successor anchor: besides its Name Note, a backed
                // claim creates exactly one zero-value Registry output.
                let others: Vec<_> = outputs
                    .iter()
                    .filter(|output| output.index != candidate.action_index)
                    .collect();
                let successor = match others.as_slice() {
                    [only] if only.value == 0 => only.nullifier,
                    _ => None,
                };
                self.accept_claim(
                    note,
                    commitment,
                    candidate.nullifier,
                    successor,
                    nfs,
                    height,
                );
            }
            note => {
                self.accept_transition(note, commitment, candidate.nullifier, nfs, height);
            }
        }
    }

    /// Offers a confirmed claim candidate; true when it spent one
    /// standing anchor, spent no Name Note, and the name was free.
    /// A rejected claim retires the anchor it spent and does not seat
    /// its successor.
    fn accept_claim(
        &mut self,
        note: &NameNote,
        commitment: NameCommitment,
        nullifier: Nullifier,
        successor: Option<Nullifier>,
        nfs: &[Nullifier],
        height: BlockHeight,
    ) -> bool {
        let spent: Vec<_> = nfs
            .iter()
            .filter(|nf| self.anchors.contains(nf))
            .copied()
            .collect();
        let name_free = self.record(note.name()).is_none();
        // Spent anchors retire on any verdict. The successor joins only
        // when this claim is admitted: one anchor, no Name Note, name free.
        let seated = successor
            .filter(|_| spent.len() == 1 && self.names_spent_by(nfs).is_empty() && name_free);
        self.anchors.retire_spent(nfs, seated, height);

        // The law: a well-formed claim spends exactly one anchor,
        // spends no Name Note, creates a zero-value successor, and
        // finds the name free.
        if successor.is_none() || spent.len() != 1 || !self.names_spent_by(nfs).is_empty() {
            self.mark_released(nfs, height);
            return false;
        }
        if !name_free {
            // A late or duplicate claim: first confirmed wins.
            return false;
        }
        self.set_record(NameRecord::create(note, commitment, nullifier, height));
        true
    }

    /// Offers a confirmed update, release, sale, list, or delist; true when
    /// the transaction spent this name's current note and the note follows
    /// it. Releases stay legal after the term.
    fn accept_transition(
        &mut self,
        note: &NameNote,
        commitment: NameCommitment,
        nullifier: Nullifier,
        nfs: &[Nullifier],
        height: BlockHeight,
    ) -> bool {
        let Some(record) = self.predecessor_spent(note, nfs) else {
            // Unbacked, or malformed (an anchor, extra names, an
            // already released record): the pool and the records
            // still follow what the chain spent.
            self.follow_spends(nfs, height);
            return false;
        };
        if note.prev() != Some(record.commitment) || !carries_forward(note, &record) {
            // The predecessor was spent whatever the note claims.
            self.release_predecessor(note.name().clone(), &record, commitment, nullifier, height);
            return false;
        }
        self.set_record(NameRecord::create(note, commitment, nullifier, height));
        true
    }

    /// The name's live note was spent but no renewal lands: the name
    /// is released, bound to the cmx and nullifier of the note that did
    /// land.
    fn release_predecessor(
        &mut self,
        name: Name,
        record: &NameRecord,
        commitment: NameCommitment,
        nullifier: Nullifier,
        height: BlockHeight,
    ) {
        let release = NameNote::Release {
            name: name.clone(),
            ua: record.ua().clone(),
            prev: record.commitment,
        };
        self.set_record(NameRecord::create(&release, commitment, nullifier, height));
    }

    /// The live predecessor this transaction spent, when it is this
    /// note's own current note. Malformed spends (extra names, an
    /// anchor, a released record) return `None`.
    fn predecessor_spent(&self, note: &NameNote, nfs: &[Nullifier]) -> Option<NameRecord> {
        let spent = self.names_spent_by(nfs);
        if spent.is_empty() {
            return None; // unbacked: a public output anyone could have written
        }
        if nfs.iter().any(|nf| self.anchors.contains(nf)) {
            return None;
        }
        if spent.as_slice() != [note.name().clone()] {
            return None;
        }
        self.record(note.name()).cloned()
    }

    /// The names whose current notes these nullifiers spend.
    fn names_spent_by(&self, nfs: &[Nullifier]) -> Vec<Name> {
        self.records
            .iter()
            .filter(|(_, record)| nfs.contains(&record.predecessor_nullifier))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// A Registry spend landed without a single usable Name Note.
    /// The pool follows the spent anchors; spent live names are
    /// marked released.
    fn follow_spends(&mut self, nfs: &[Nullifier], height: BlockHeight) {
        self.anchors.retire_spent(nfs, None, height);
        self.mark_released(nfs, height);
    }

    /// Marks every live name released whose current note these
    /// nullifiers spent. A no-op when the spend touched no Name Note.
    fn mark_released(&mut self, nfs: &[Nullifier], height: BlockHeight) {
        for name in self.names_spent_by(nfs) {
            let Some(record) = self.record(&name).cloned() else {
                continue;
            };
            let released = NameNote::Release {
                name: name.clone(),
                ua: record.ua().clone(),
                prev: record.commitment,
            };
            self.set_record(NameRecord {
                note: released,
                confirmed_height: height,
                ..record
            });
        }
    }

    fn set_record(&mut self, record: NameRecord) {
        let name = record.name().clone();
        let history = self.history.entry(name.clone()).or_default();
        if let Some(previous) = history.last() {
            debug_assert!(previous.confirmed_height <= record.confirmed_height);
        }
        history.push(record.clone());
        if record.action().is_release() {
            self.records.remove(&name);
        } else {
            self.records.insert(name, record);
        }
    }

    /// Every name record live at the applied tip; diagnostics only.
    pub fn name_chain(&self) -> impl Iterator<Item = &NameRecord> {
        self.records.values()
    }

    /// The anchor lineage pool — the only source of claim authority.
    pub fn anchor_pool(&self) -> &BTreeSet<Nullifier> {
        self.anchors.live()
    }

    /// The first anchor in pool order that `spendable` accepts.
    /// `None` when the pool is empty or every anchor is refused.
    pub fn spendable_claim_anchor(
        &self,
        mut spendable: impl FnMut(Nullifier) -> bool,
    ) -> Option<Nullifier> {
        self.anchor_pool().iter().copied().find(|&nf| spendable(nf))
    }

    /// Whether the pool has ever held an anchor.
    pub fn anchors_adopted(&self) -> bool {
        self.anchors.adopted()
    }

    /// Truncates every name's record chain to `height` and rebuilds the
    /// records live at that tip. Callers pass walk-found heights at or above
    /// the boot origin.
    pub fn truncate_to_height(&mut self, height: BlockHeight) {
        self.history.retain(|_, records| {
            while records
                .last()
                .is_some_and(|record| record.confirmed_height > height)
            {
                records.pop();
            }
            !records.is_empty()
        });

        self.records.clear();
        for records in self.history.values() {
            if let Some(record) = records
                .last()
                .filter(|record| !record.action().is_release())
            {
                self.records.insert(record.name().clone(), record.clone());
            }
        }
        self.anchors.truncate_to(height);
    }
}
