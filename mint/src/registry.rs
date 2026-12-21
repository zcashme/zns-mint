pub mod listing;
pub mod protection;

mod anchor_pool;

use anchor_pool::AnchorPool;

pub use anchor_pool::{is_ceremony_fill, ANCHOR_POOL_SIZE};
use listing::{listable, AuctionTerms, BuyTerms};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use orchard::note::Nullifier;
use thiserror::Error;
use time::Timestamp;
use transparent::address::TransparentAddress;
use zcash_address::unified;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;

use crate::note::request::Request;
use crate::note::{DecryptedNameNote, Expiry, Name, NameCommitment, NameNote, Term};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RequestRefusal {
    #[error("name is unavailable")]
    Unavailable,
    #[error("sender is not the controller")]
    NotController,
    #[error("invalid terms")]
    InvalidTerms,
    #[error("auction starts at height {start}")]
    NotStarted { start: BlockHeight },
}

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

    pub fn ua(&self) -> &unified::Address {
        self.note.ua()
    }

    pub fn expires_at(&self) -> Expiry {
        self.note.expires_at().unwrap_or(Expiry::Never)
    }

    pub fn is_listed(&self) -> bool {
        matches!(self.note, NameNote::List { .. } | NameNote::Auction { .. })
    }

    pub fn is_release_due(&self, mtp: Timestamp) -> bool {
        self.expires_at().expired(mtp)
    }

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

fn carries_forward(note: &NameNote, record: &NameRecord) -> bool {
    match note {
        NameNote::List { ua, expires_at, .. }
        | NameNote::Auction { ua, expires_at, .. }
        | NameNote::Delist { ua, expires_at, .. } => {
            *expires_at == record.expires_at() && ua == record.ua()
        }
        NameNote::Sale { expires_at, .. } => {
            *expires_at == record.expires_at() && record.is_listed()
        }
        _ => true,
    }
}

pub struct RegistryOutput {
    pub index: usize,
    pub value: u64,
    pub nullifier: Option<Nullifier>,
}

#[derive(Default)]
pub struct Registry {
    records: BTreeMap<Name, NameRecord>,
    history: BTreeMap<Name, Vec<NameRecord>>,
    anchors: AnchorPool,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn authorize_buy(
        &self,
        name: &Name,
        height: BlockHeight,
        mtp: Timestamp,
    ) -> Result<BuyTerms, RequestRefusal> {
        let record = self.record(name).ok_or(RequestRefusal::Unavailable)?;
        let (pay_to, price, dutch) = match &record.note {
            NameNote::List { pay_to, price, .. } => (*pay_to, *price, false),
            NameNote::Auction { pay_to, terms, .. } => {
                if height < terms.start {
                    return Err(RequestRefusal::NotStarted { start: terms.start });
                }
                let price = terms.price_at(height).ok_or(RequestRefusal::Unavailable)?;
                (*pay_to, price, true)
            }
            NameNote::Claim { .. }
            | NameNote::Update { .. }
            | NameNote::Release { .. }
            | NameNote::Sale { .. }
            | NameNote::Delist { .. } => return Err(RequestRefusal::Unavailable),
        };
        if record.is_release_due(mtp) {
            return Err(RequestRefusal::Unavailable);
        }
        Ok(BuyTerms {
            seller: record.ua().clone(),
            pay_to,
            price,
            dutch,
            term: record.expires_at(),
            held: record.commitment,
        })
    }

    pub fn authorize_list(
        &self,
        name: &Name,
        ua: &unified::Address,
        pay_to: TransparentAddress,
        price: Zatoshis,
        mtp: Timestamp,
    ) -> Result<NameNote, RequestRefusal> {
        let record = self.record(name).ok_or(RequestRefusal::Unavailable)?;
        if record.is_release_due(mtp) {
            return Err(RequestRefusal::Unavailable);
        }
        if ua != record.ua() {
            return Err(RequestRefusal::NotController);
        }
        Ok(NameNote::List {
            name: name.clone(),
            ua: ua.clone(),
            pay_to,
            price,
            expires_at: record.expires_at(),
            prev: record.commitment,
        })
    }

    pub fn authorize_auction(
        &self,
        name: &Name,
        ua: &unified::Address,
        pay_to: TransparentAddress,
        terms: &AuctionTerms,
        mtp: Timestamp,
        height: BlockHeight,
    ) -> Result<NameNote, RequestRefusal> {
        let record = self.record(name).ok_or(RequestRefusal::Unavailable)?;
        if record.is_release_due(mtp) {
            return Err(RequestRefusal::Unavailable);
        }
        listable(terms, height)?;
        if ua != record.ua() {
            return Err(RequestRefusal::NotController);
        }
        Ok(NameNote::Auction {
            name: name.clone(),
            ua: ua.clone(),
            pay_to,
            terms: terms.clone(),
            expires_at: record.expires_at(),
            prev: record.commitment,
        })
    }

    pub fn authorize_delist(
        &self,
        name: &Name,
        ua: &unified::Address,
        mtp: Timestamp,
    ) -> Result<NameNote, RequestRefusal> {
        let record = self.record(name).ok_or(RequestRefusal::Unavailable)?;
        if record.is_release_due(mtp) {
            return Err(RequestRefusal::Unavailable);
        }
        if record.ua() != ua {
            return Err(RequestRefusal::NotController);
        }
        if !record.is_listed() {
            return Err(RequestRefusal::Unavailable);
        }
        Ok(NameNote::Delist {
            name: name.clone(),
            ua: ua.clone(),
            expires_at: record.expires_at(),
            prev: record.commitment,
        })
    }

    pub fn authorize_claim(
        &self,
        name: Name,
        ua: unified::Address,
        term: Term,
        mtp: Timestamp,
    ) -> Result<NameNote, RequestRefusal> {
        if !self.is_available(&name) {
            return Err(RequestRefusal::Unavailable);
        }
        let expires_at = term.claim_expiry(mtp).ok_or(RequestRefusal::InvalidTerms)?;
        Ok(NameNote::Claim {
            name,
            ua,
            expires_at,
        })
    }

    pub fn authorize_update(
        &self,
        name: &Name,
        ua: &unified::Address,
        term: Term,
        mtp: Timestamp,
    ) -> Result<NameNote, RequestRefusal> {
        let record = self.record(name).ok_or(RequestRefusal::Unavailable)?;
        if record.is_release_due(mtp) {
            return Err(RequestRefusal::Unavailable);
        }
        let expires_at = record
            .expires_at()
            .extend(term, mtp)
            .ok_or(RequestRefusal::InvalidTerms)?;
        Ok(NameNote::Update {
            name: name.clone(),
            ua: ua.clone(),
            expires_at,
            prev: record.commitment,
        })
    }

    pub fn authorize_release(
        &self,
        name: &Name,
        ua: &unified::Address,
        mtp: Timestamp,
    ) -> Result<NameNote, RequestRefusal> {
        let record = self.record(name).ok_or(RequestRefusal::Unavailable)?;
        if record.is_release_due(mtp) {
            return Err(RequestRefusal::Unavailable);
        }
        if record.ua() != ua {
            return Err(RequestRefusal::NotController);
        }
        Ok(NameNote::Release {
            name: name.clone(),
            ua: ua.clone(),
            prev: record.commitment,
        })
    }

    pub fn allows_challenge(
        &self,
        request: &Request,
        height: BlockHeight,
        mtp: Timestamp,
    ) -> Result<(), RequestRefusal> {
        match request {
            Request::Update { name, ua, term } => self.authorize_update(name, ua, *term, mtp),
            Request::Release { name, ua } => self.authorize_release(name, ua, mtp),
            Request::List {
                name,
                ua,
                pay_to,
                price,
            } => self.authorize_list(name, ua, *pay_to, *price, mtp),
            Request::Auction {
                name,
                ua,
                pay_to,
                terms,
            } => self.authorize_auction(name, ua, *pay_to, terms, mtp, height),
            Request::Delist { name, ua } => self.authorize_delist(name, ua, mtp),
            Request::Claim { .. } | Request::Buy { .. } => {
                unreachable!("a claim or a buy never has a challenge")
            }
        }
        .map(|_| ())
    }

    pub fn sale_transfer(
        &self,
        name: &Name,
        buyer: &unified::Address,
        expires_at: Expiry,
        held: NameCommitment,
    ) -> Option<NameNote> {
        let record = self.record(name)?;
        if record.commitment != held || !record.is_listed() {
            return None;
        }
        Some(NameNote::Sale {
            name: name.clone(),
            ua: buyer.clone(),
            expires_at,
            prev: record.commitment,
        })
    }

    pub fn record(&self, name: &Name) -> Option<&NameRecord> {
        self.records.get(name)
    }

    pub fn record_history(&self, name: &Name) -> &[NameRecord] {
        self.history.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn is_available(&self, name: &Name) -> bool {
        self.record(name).is_none()
    }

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

    pub fn apply_transaction(
        &mut self,
        height: BlockHeight,
        nfs: &[Nullifier],
        outputs: &[RegistryOutput],
        notes: &[DecryptedNameNote],
    ) {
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
        let seated = successor
            .filter(|_| spent.len() == 1 && self.names_spent_by(nfs).is_empty() && name_free);
        self.anchors.retire_spent(nfs, seated, height);

        if successor.is_none() || spent.len() != 1 || !self.names_spent_by(nfs).is_empty() {
            self.mark_released(nfs, height);
            return false;
        }
        if !name_free {
            return false;
        }
        self.set_record(NameRecord::create(note, commitment, nullifier, height));
        true
    }

    fn accept_transition(
        &mut self,
        note: &NameNote,
        commitment: NameCommitment,
        nullifier: Nullifier,
        nfs: &[Nullifier],
        height: BlockHeight,
    ) -> bool {
        let Some(record) = self.predecessor_spent(note, nfs) else {
            self.follow_spends(nfs, height);
            return false;
        };
        if note.prev() != Some(record.commitment) || !carries_forward(note, &record) {
            self.release_predecessor(note.name().clone(), &record, commitment, nullifier, height);
            return false;
        }
        self.set_record(NameRecord::create(note, commitment, nullifier, height));
        true
    }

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

    fn predecessor_spent(&self, note: &NameNote, nfs: &[Nullifier]) -> Option<NameRecord> {
        let spent = self.names_spent_by(nfs);
        if spent.is_empty() {
            return None;
        }
        if nfs.iter().any(|nf| self.anchors.contains(nf)) {
            return None;
        }
        if spent.as_slice() != [note.name().clone()] {
            return None;
        }
        self.record(note.name()).cloned()
    }

    fn names_spent_by(&self, nfs: &[Nullifier]) -> Vec<Name> {
        self.records
            .iter()
            .filter(|(_, record)| nfs.contains(&record.predecessor_nullifier))
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn follow_spends(&mut self, nfs: &[Nullifier], height: BlockHeight) {
        self.anchors.retire_spent(nfs, None, height);
        self.mark_released(nfs, height);
    }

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
        if matches!(record.note, NameNote::Release { .. }) {
            self.records.remove(&name);
        } else {
            self.records.insert(name, record);
        }
    }

    pub fn name_chain(&self) -> impl Iterator<Item = &NameRecord> {
        self.records.values()
    }

    pub fn anchor_pool(&self) -> &BTreeSet<Nullifier> {
        self.anchors.live()
    }

    pub fn spendable_claim_anchor(
        &self,
        mut spendable: impl FnMut(Nullifier) -> bool,
    ) -> Option<Nullifier> {
        self.anchor_pool().iter().copied().find(|&nf| spendable(nf))
    }

    pub fn anchors_adopted(&self) -> bool {
        self.anchors.adopted()
    }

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
                .filter(|record| !matches!(record.note, NameNote::Release { .. }))
            {
                self.records.insert(record.name().clone(), record.clone());
            }
        }
        self.anchors.truncate_to(height);
    }
}
