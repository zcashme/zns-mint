use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::num::NonZeroU32;

use orchard::note::Note as OrchardNote;
use orchard::ValuePool;
use sapling::Note as SaplingNote;
use shardtree::store::ShardStore;
use transparent::address::TransparentAddress;
use transparent::bundle::OutPoint;
use zcash_client_backend::data_api::wallet::input_selection::LockFilter;
use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, TargetHeight};
use zcash_client_backend::data_api::{
    AccountMeta, ChangeReceivers, CoinbaseFilter, InputSource, MaxSpendMode, NoteFilter, PoolMeta,
    ReceivedNotes, TargetValue, TransactionStatus,
};
use zcash_client_backend::fees::StandardFeeRule;
use zcash_client_backend::wallet::{
    Note, NoteId, OutputRef, ReceivedNote, WalletTransparentOutput,
};
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::{BlockHeight, Parameters, H0};
use zcash_protocol::value::Zatoshis;
use zcash_protocol::ShieldedPool;
use zip32::{AccountId, Scope};

use super::read::WalletError;
use super::Wallet;

impl<P: Parameters> Wallet<P> {
    pub(super) fn sapling_note_is_spent(
        &self,
        note_id: &NoteId,
        target_height: TargetHeight,
    ) -> bool {
        self.sapling_note_spends
            .get(note_id)
            .is_some_and(|txid| self.spend_confirms_or_blocks(txid, target_height))
    }

    pub(super) fn ironwood_note_is_spent(
        &self,
        note_id: &NoteId,
        target_height: TargetHeight,
    ) -> bool {
        self.ironwood_note_spends
            .get(note_id)
            .is_some_and(|txid| self.spend_confirms_or_blocks(txid, target_height))
    }

    fn spend_confirms_or_blocks(&self, txid: &TxId, target_height: TargetHeight) -> bool {
        match self.transaction_statuses.get(txid) {
            Some(TransactionStatus::Mined(_)) => true,
            Some(TransactionStatus::NotInMainChain | TransactionStatus::TxidNotRecognized) => {
                self.unmined_spend_still_blocks(txid, target_height)
            }
            None => true,
        }
    }

    fn unmined_spend_still_blocks(&self, txid: &TxId, target_height: TargetHeight) -> bool {
        self.transactions
            .get(txid)
            .map(|tx| {
                let expiry = tx.expiry_height();
                expiry == H0 || expiry >= BlockHeight::from(target_height)
            })
            .unwrap_or(true)
    }

    pub(super) fn required_confirmations(
        &self,
        txid: &TxId,
        is_change: bool,
        policy: ConfirmationsPolicy,
    ) -> NonZeroU32 {
        if is_change || self.trusted_transactions.contains(txid) {
            policy.trusted()
        } else {
            policy.untrusted()
        }
    }

    pub(super) fn lock_admits(
        &self,
        output: &OutputRef,
        target_height: TargetHeight,
        lock_filter: LockFilter<'_>,
    ) -> bool {
        match self.locks.get(output) {
            None => true,
            Some((owner, expiry)) => {
                if *expiry < BlockHeight::from(target_height) {
                    true
                } else {
                    match lock_filter {
                        LockFilter::Unfiltered => true,
                        LockFilter::Policy(policy) => policy.overridable_owners().contains(owner),
                    }
                }
            }
        }
    }

    fn lock_is_live(&self, output: &OutputRef, target_height: TargetHeight) -> bool {
        self.locks
            .get(output)
            .is_some_and(|(_, expiry)| *expiry >= BlockHeight::from(target_height))
    }

    fn lock_tier_order(
        &self,
        left: &NoteId,
        right: &NoteId,
        target_height: TargetHeight,
        lock_filter: LockFilter<'_>,
    ) -> Ordering {
        let LockFilter::Policy(policy) = lock_filter else {
            return Ordering::Equal;
        };
        if !policy.admits_locked() {
            return Ordering::Equal;
        }
        let left_locked = self.lock_is_live(&OutputRef::from(*left), target_height);
        let right_locked = self.lock_is_live(&OutputRef::from(*right), target_height);
        if policy.prefers_locked() {
            right_locked.cmp(&left_locked)
        } else {
            left_locked.cmp(&right_locked)
        }
    }

    pub(crate) fn mined_height(&self, txid: &TxId) -> Option<BlockHeight> {
        match self.transaction_statuses.get(txid) {
            Some(TransactionStatus::Mined(height)) => Some(*height),
            _ => None,
        }
    }

    fn confirmations_satisfied(
        &self,
        txid: &TxId,
        is_change: bool,
        target_height: TargetHeight,
        policy: ConfirmationsPolicy,
    ) -> bool {
        match self.mined_height(txid) {
            Some(mined) => {
                let required = self.required_confirmations(txid, is_change, policy);
                target_height.saturating_sub(u32::from(required)) >= mined
            }
            None => false,
        }
    }

    pub(crate) fn sapling_received_note(
        &self,
        note_id: NoteId,
    ) -> Option<ReceivedNote<NoteId, SaplingNote>> {
        let output = self.sapling_notes.get(&note_id)?;
        Some(ReceivedNote::from_parts(
            note_id,
            *note_id.txid(),
            note_id.output_index(),
            output.note().clone(),
            output.recipient_key_scope()?,
            output.note_commitment_tree_position(),
            self.mined_height(note_id.txid()),
            None,
        ))
    }

    pub(crate) fn ironwood_received_note(
        &self,
        note_id: NoteId,
    ) -> Option<ReceivedNote<NoteId, OrchardNote>> {
        let output = self.ironwood_notes.get(&note_id)?;
        Some(ReceivedNote::from_parts(
            note_id,
            *note_id.txid(),
            note_id.output_index(),
            output.note().0,
            output.recipient_key_scope()?,
            output.note_commitment_tree_position(),
            self.mined_height(note_id.txid()),
            None,
        ))
    }

    fn eligible_sapling(
        &self,
        account: AccountId,
        target_height: TargetHeight,
        confirmations_policy: Option<ConfirmationsPolicy>,
        exclude: &[NoteId],
        lock_filter: LockFilter<'_>,
    ) -> Vec<ReceivedNote<NoteId, SaplingNote>> {
        let mut notes: Vec<_> = self
            .sapling_notes
            .iter()
            .filter(|(note_id, output)| {
                *output.account_id() == account
                    && !exclude.contains(note_id)
                    && output.recipient_key_scope().is_some()
                    && !self.sapling_note_is_spent(note_id, target_height)
                    && self.lock_admits(&OutputRef::from(**note_id), target_height, lock_filter)
                    && confirmations_policy.is_none_or(|policy| {
                        self.confirmations_satisfied(
                            note_id.txid(),
                            output.is_change()
                                || output.recipient_key_scope() == Some(Scope::Internal),
                            target_height,
                            policy,
                        )
                    })
            })
            .filter_map(|(note_id, _)| self.sapling_received_note(*note_id))
            .collect();
        notes.sort_by(|a, b| {
            self.lock_tier_order(
                a.internal_note_id(),
                b.internal_note_id(),
                target_height,
                lock_filter,
            )
            .then(
                a.note_commitment_tree_position()
                    .cmp(&b.note_commitment_tree_position()),
            )
        });
        notes
    }

    fn eligible_ironwood(
        &self,
        account: AccountId,
        target_height: TargetHeight,
        confirmations_policy: Option<ConfirmationsPolicy>,
        exclude: &[NoteId],
        lock_filter: LockFilter<'_>,
    ) -> Vec<ReceivedNote<NoteId, OrchardNote>> {
        let mut notes: Vec<_> = self
            .ironwood_notes
            .iter()
            .filter(|(note_id, output)| {
                *output.account_id() == account
                    && !exclude.contains(note_id)
                    && output.recipient_key_scope().is_some()
                    && !self.ironwood_note_is_spent(note_id, target_height)
                    && self.lock_admits(&OutputRef::from(**note_id), target_height, lock_filter)
                    && confirmations_policy.is_none_or(|policy| {
                        self.confirmations_satisfied(
                            note_id.txid(),
                            output.is_change()
                                || output.recipient_key_scope() == Some(Scope::Internal),
                            target_height,
                            policy,
                        )
                    })
            })
            .filter_map(|(note_id, _)| self.ironwood_received_note(*note_id))
            .collect();
        notes.sort_by(|a, b| {
            self.lock_tier_order(
                a.internal_note_id(),
                b.internal_note_id(),
                target_height,
                lock_filter,
            )
            .then(
                a.note_commitment_tree_position()
                    .cmp(&b.note_commitment_tree_position()),
            )
        });
        notes
    }

    fn everything_spendable(
        &self,
        account: AccountId,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[NoteId],
        lock_filter: LockFilter<'_>,
    ) -> bool {
        for pool in sources {
            match pool {
                ShieldedPool::Sapling => {
                    let eligible: BTreeSet<_> = self
                        .eligible_sapling(
                            account,
                            target_height,
                            Some(confirmations_policy),
                            exclude,
                            lock_filter,
                        )
                        .into_iter()
                        .map(|note| *note.internal_note_id())
                        .collect();
                    let leftover = self.sapling_notes.iter().any(|(note_id, output)| {
                        *output.account_id() == account
                            && !exclude.contains(note_id)
                            && output.recipient_key_scope().is_some()
                            && output.note().value().inner() > u64::from(MARGINAL_FEE)
                            && !self.sapling_note_is_spent(note_id, target_height)
                            && !eligible.contains(note_id)
                    });
                    if leftover {
                        return false;
                    }
                }
                ShieldedPool::Ironwood => {
                    let eligible: BTreeSet<_> = self
                        .eligible_ironwood(
                            account,
                            target_height,
                            Some(confirmations_policy),
                            exclude,
                            lock_filter,
                        )
                        .into_iter()
                        .map(|note| *note.internal_note_id())
                        .collect();
                    let leftover = self.ironwood_notes.iter().any(|(note_id, output)| {
                        *output.account_id() == account
                            && !exclude.contains(note_id)
                            && output.recipient_key_scope().is_some()
                            && output.note().0.value().inner() > u64::from(MARGINAL_FEE)
                            && !self.ironwood_note_is_spent(note_id, target_height)
                            && !eligible.contains(note_id)
                    });
                    if leftover {
                        return false;
                    }
                }
                ShieldedPool::Orchard => {}
            }
        }
        true
    }

    fn note_matches_filter(
        &self,
        value: Zatoshis,
        filter: &NoteFilter,
        account_balance: Zatoshis,
    ) -> Option<bool> {
        match filter {
            NoteFilter::ExceedsMinValue(min) => Some(value > *min),
            NoteFilter::ExceedsBalancePercentage(pct) => {
                let threshold = (u64::from(account_balance) * u64::from(pct.value())) / 100;
                Some(u64::from(value) >= threshold)
            }
            NoteFilter::ExceedsPriorSendPercentile(pct) => self
                .prior_send_threshold(pct.value())
                .map(|threshold| value >= threshold),
            NoteFilter::Combine(a, b) => {
                match (
                    self.note_matches_filter(value, a, account_balance),
                    self.note_matches_filter(value, b, account_balance),
                ) {
                    (None, None) => None,
                    (a, b) => Some(a.unwrap_or(true) && b.unwrap_or(true)),
                }
            }
            NoteFilter::Attempt {
                condition,
                fallback,
            } => self
                .note_matches_filter(value, condition, account_balance)
                .or_else(|| self.note_matches_filter(value, fallback, account_balance)),
        }
    }

    fn prior_send_threshold(&self, pct: u8) -> Option<Zatoshis> {
        let mut values: Vec<u64> = self
            .sent_outputs
            .values()
            .flat_map(|outputs| outputs.iter().map(|o| u64::from(o.value())))
            .collect();
        if values.is_empty() {
            return None;
        }
        values.sort_unstable();
        let rank = (values.len() * usize::from(pct) / 100).saturating_sub(1);
        Zatoshis::from_u64(values[rank.min(values.len() - 1)]).ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn pool_meta(
        &self,
        account: AccountId,
        pool: ShieldedPool,
        selector: &NoteFilter,
        target_height: TargetHeight,
        exclude: &[NoteId],
        lock_filter: LockFilter<'_>,
        account_balance: Zatoshis,
    ) -> Option<PoolMeta> {
        let values: Vec<Zatoshis> = match pool {
            ShieldedPool::Sapling => self
                .eligible_sapling(account, target_height, None, exclude, lock_filter)
                .into_iter()
                .map(|note| {
                    note.note_value()
                        .expect("Sapling note values are within valid ZEC bounds by consensus")
                })
                .collect(),
            ShieldedPool::Ironwood => self
                .eligible_ironwood(account, target_height, None, exclude, lock_filter)
                .into_iter()
                .map(|note| {
                    note.note_value()
                        .expect("Ironwood note values are within valid ZEC bounds by consensus")
                })
                .collect(),
            ShieldedPool::Orchard => return None,
        };

        let mut count = 0usize;
        let mut total = Zatoshis::ZERO;
        for value in values {
            if self.note_matches_filter(value, selector, account_balance)? {
                count += 1;
                total = (total + value)
                    .expect("balance cannot overflow MAX_MONEY; mirrors upstream Balance::total");
            }
        }
        Some(PoolMeta::new(count, total))
    }

    fn shielded_unspent_total(
        &self,
        account: AccountId,
        target_height: TargetHeight,
        exclude: &[NoteId],
        lock_filter: LockFilter<'_>,
    ) -> Zatoshis {
        let sapling = self
            .eligible_sapling(account, target_height, None, exclude, lock_filter)
            .into_iter()
            .map(|note| {
                note.note_value()
                    .expect("Sapling note values are within valid ZEC bounds by consensus")
            });
        let ironwood = self
            .eligible_ironwood(account, target_height, None, exclude, lock_filter)
            .into_iter()
            .map(|note| {
                note.note_value()
                    .expect("Ironwood note values are within valid ZEC bounds by consensus")
            });
        sapling.chain(ironwood).fold(Zatoshis::ZERO, |acc, value| {
            (acc + value).expect("balance cannot overflow MAX_MONEY")
        })
    }
}

impl<P: Parameters> InputSource for Wallet<P> {
    type Error = WalletError;
    type AccountId = AccountId;
    type NoteRef = NoteId;

    fn get_spendable_note(
        &self,
        txid: &TxId,
        protocol: ShieldedPool,
        index: u32,
        target_height: TargetHeight,
        lock_filter: LockFilter<'_>,
    ) -> Result<Option<ReceivedNote<Self::NoteRef, Note>>, Self::Error> {
        let Some(index) = u16::try_from(index).ok() else {
            return Ok(None);
        };
        let note_id = NoteId::new(*txid, protocol, index);
        match protocol {
            ShieldedPool::Sapling => {
                if self.sapling_note_is_spent(&note_id, target_height)
                    || !self.lock_admits(&OutputRef::from(note_id), target_height, lock_filter)
                    || self.mined_height(txid).is_none()
                {
                    return Ok(None);
                }
                Ok(self
                    .sapling_received_note(note_id)
                    .map(|note| note.map_note(Note::Sapling)))
            }
            ShieldedPool::Ironwood => {
                if self.ironwood_note_is_spent(&note_id, target_height)
                    || !self.lock_admits(&OutputRef::from(note_id), target_height, lock_filter)
                    || self.mined_height(txid).is_none()
                {
                    return Ok(None);
                }
                Ok(self.ironwood_received_note(note_id).map(|note| {
                    note.map_note(|note| Note::Orchard {
                        note,
                        pool: ValuePool::Ironwood,
                    })
                }))
            }
            ShieldedPool::Orchard => Ok(None),
        }
    }

    fn anchor_computable(
        &self,
        protocol: ShieldedPool,
        height: BlockHeight,
    ) -> Result<bool, Self::Error> {
        let checkpoint = match protocol {
            ShieldedPool::Sapling => self.sapling_tree.store().get_checkpoint(&height),
            ShieldedPool::Ironwood => self.ironwood_tree.store().get_checkpoint(&height),
            ShieldedPool::Orchard => self.orchard_tree.store().get_checkpoint(&height),
        };
        Ok(super::from_infallible(checkpoint).is_some())
    }

    fn select_spendable_notes(
        &self,
        account: Self::AccountId,
        target_value: TargetValue,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        if !self.ufvks.contains_key(&account) {
            return Err(WalletError::AccountUnknown(account));
        }
        if matches!(
            target_value,
            TargetValue::AllFunds(MaxSpendMode::Everything)
        ) && !self.everything_spendable(
            account,
            sources,
            target_height,
            confirmations_policy,
            exclude,
            lock_filter,
        ) {
            return Err(WalletError::UnspendableFunds);
        }

        let mut sapling = Vec::new();
        let mut ironwood = Vec::new();
        let mut accumulated = Zatoshis::ZERO;

        for pool in sources {
            match pool {
                ShieldedPool::Sapling => {
                    for note in self.eligible_sapling(
                        account,
                        target_height,
                        Some(confirmations_policy),
                        exclude,
                        lock_filter,
                    ) {
                        let take = match target_value {
                            TargetValue::AtLeast(target) => accumulated < target,
                            TargetValue::AllFunds(_) => true,
                        };
                        let value = note
                            .note_value()
                            .expect("Sapling note values are within valid ZEC bounds by consensus");
                        if value <= MARGINAL_FEE {
                            continue;
                        }
                        accumulated = (accumulated + value).expect(
                            "selection cannot overflow MAX_MONEY; mirrors upstream Balance::total",
                        );
                        if !take {
                            break;
                        }
                        sapling.push(note);
                    }
                }
                ShieldedPool::Ironwood => {
                    for note in self.eligible_ironwood(
                        account,
                        target_height,
                        Some(confirmations_policy),
                        exclude,
                        lock_filter,
                    ) {
                        let take = match target_value {
                            TargetValue::AtLeast(target) => accumulated < target,
                            TargetValue::AllFunds(_) => true,
                        };
                        let value = note.note_value().expect(
                            "Ironwood note values are within valid ZEC bounds by consensus",
                        );
                        if value <= MARGINAL_FEE {
                            continue;
                        }
                        accumulated = (accumulated + value).expect(
                            "selection cannot overflow MAX_MONEY; mirrors upstream Balance::total",
                        );
                        if !take {
                            break;
                        }
                        ironwood.push(note);
                    }
                }
                ShieldedPool::Orchard => {}
            }
        }

        Ok(ReceivedNotes::new(sapling, Vec::new(), ironwood))
    }

    fn select_unspent_notes(
        &self,
        account: Self::AccountId,
        sources: &[ShieldedPool],
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<ReceivedNotes<Self::NoteRef>, Self::Error> {
        if !self.ufvks.contains_key(&account) {
            return Err(WalletError::AccountUnknown(account));
        }

        let mut sapling = Vec::new();
        let mut ironwood = Vec::new();
        for pool in sources {
            match pool {
                ShieldedPool::Sapling => sapling.extend(self.eligible_sapling(
                    account,
                    target_height,
                    None,
                    exclude,
                    lock_filter,
                )),
                ShieldedPool::Ironwood => ironwood.extend(self.eligible_ironwood(
                    account,
                    target_height,
                    None,
                    exclude,
                    lock_filter,
                )),
                ShieldedPool::Orchard => {}
            }
        }
        Ok(ReceivedNotes::new(sapling, Vec::new(), ironwood))
    }

    fn get_change_receivers(
        &self,
        account: Self::AccountId,
    ) -> Result<ChangeReceivers, Self::Error> {
        let ufvk = self
            .ufvks
            .get(&account)
            .ok_or(WalletError::AccountUnknown(account))?;
        Ok(ChangeReceivers::from_uivk(
            &ufvk.to_unified_incoming_viewing_key(),
        ))
    }

    fn get_account_metadata(
        &self,
        account: Self::AccountId,
        selector: &NoteFilter,
        target_height: TargetHeight,
        exclude: &[Self::NoteRef],
        lock_filter: LockFilter<'_>,
    ) -> Result<AccountMeta, Self::Error> {
        if !self.ufvks.contains_key(&account) {
            return Err(WalletError::AccountUnknown(account));
        }

        let account_balance =
            self.shielded_unspent_total(account, target_height, exclude, lock_filter);

        let sapling_meta = self.pool_meta(
            account,
            ShieldedPool::Sapling,
            selector,
            target_height,
            exclude,
            lock_filter,
            account_balance,
        );
        let ironwood_meta = self.pool_meta(
            account,
            ShieldedPool::Ironwood,
            selector,
            target_height,
            exclude,
            lock_filter,
            account_balance,
        );
        Ok(AccountMeta::new(
            sapling_meta,
            None,
            ironwood_meta,
            self.get_change_receivers(account)?,
        ))
    }

    fn get_unspent_transparent_output(
        &self,
        _outpoint: &OutPoint,
        _target_height: TargetHeight,
    ) -> Result<Option<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        Ok(None)
    }

    fn get_spendable_transparent_outputs(
        &self,
        _address: &TransparentAddress,
        _target_height: TargetHeight,
        _confirmations_policy: ConfirmationsPolicy,
        _output_filter: CoinbaseFilter,
        _lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        Ok(Vec::new())
    }

    fn select_spendable_transparent_outputs(
        &self,
        _account: Self::AccountId,
        _target_height: TargetHeight,
        _confirmations_policy: ConfirmationsPolicy,
        _output_filter: CoinbaseFilter,
        _address_allow_list: Option<&[TransparentAddress]>,
        _target_value: TargetValue,
        _max_inputs: usize,
        _fee_rule: &StandardFeeRule,
        _lock_filter: LockFilter<'_>,
    ) -> Result<Vec<WalletTransparentOutput<Self::AccountId>>, Self::Error> {
        Ok(Vec::new())
    }
}
