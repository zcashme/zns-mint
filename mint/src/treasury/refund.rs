//! Refunds due from the run loop.
//!
//! A refund is a Treasury payment, funded from Sapling or Ironwood, with
//! change in Ironwood, and the wallet's from there, like a sweep. Its amount
//! is fixed when it is admitted: the payment less `CHALLENGE_FEE`, so the
//! payer covers the fee. A refund is built on the tip pass after its
//! payment's block.

use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;

use crate::note::Name;

/// Paid by every update, release, buy, list or delist request, and
/// withheld from every refund. Equivalent to `ACTION_FEE * 100`.
pub const CHALLENGE_FEE: Zatoshis = Zatoshis::const_from_u64(100_000);

/// `paid` minus `CHALLENGE_FEE`, when that remainder is positive.
fn refund_output(paid: Zatoshis) -> Option<Zatoshis> {
    (paid - CHALLENGE_FEE).filter(|output| *output > Zatoshis::ZERO)
}

/// One refund due: the payment it answers, where it goes, how much.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefundRequest {
    payment: TxId,
    recipient: UnifiedAddress,
    /// What the Treasury pays back: the payment less the withheld fee.
    amount: Zatoshis,
    name: Name,
    height: BlockHeight,
    /// A sentence sent with the payment. Absent on a plain refund.
    note: Option<String>,
}

impl RefundRequest {
    /// The transaction that carried the payment.
    pub fn payment(&self) -> TxId {
        self.payment
    }

    pub fn recipient(&self) -> &UnifiedAddress {
        &self.recipient
    }

    pub fn amount(&self) -> Zatoshis {
        self.amount
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The sentence that rides with this payment, when it has one.
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }
}

/// Refunds due, in admission order. A refund leaves when it is built and
/// accepted (`paid`) or when a reorg orphans its payment's block
/// (`truncate_to`); nothing else removes it.
#[derive(Clone, Debug, Default)]
pub struct RefundQueue {
    refunds_due: Vec<RefundRequest>,
}

impl RefundQueue {
    /// Owes `recipient` what `refundable` leaves after the withheld fee. A
    /// payment that leaves nothing is kept.
    pub fn admit(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        refundable: Zatoshis,
    ) {
        self.admit_with_note(txid, recipient, name, height, refundable, None);
    }

    /// [`admit`](Self::admit), and `note` is paid back with the zatoshis.
    pub fn admit_with_note(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        refundable: Zatoshis,
        note: Option<String>,
    ) {
        let Some(amount) = refund_output(refundable) else {
            // Nothing is queued. The sentence stays on this record.
            tracing::info!(
                %txid,
                name = %name.as_str(),
                refundable = refundable.into_u64(),
                note = note.as_deref(),
                "payment kept"
            );
            return;
        };
        tracing::info!(
            %txid,
            name = %name.as_str(),
            refundable = refundable.into_u64(),
            refund = amount.into_u64(),
            "payment refund"
        );
        self.refunds_due.push(RefundRequest {
            payment: txid,
            recipient: recipient.clone(),
            amount,
            name: name.clone(),
            height,
            note,
        });
    }

    /// The refunds whose payment is below `tip`, in admission order.
    pub fn due(&self, tip: BlockHeight) -> Vec<RefundRequest> {
        self.refunds_due
            .iter()
            .filter(|refund| refund.height < tip)
            .cloned()
            .collect()
    }

    /// Whether no refund is queued, due or not.
    pub fn is_empty(&self) -> bool {
        self.refunds_due.is_empty()
    }

    /// `built` is built and the node accepted it. One transaction can carry
    /// several refunds, so only the entry equal to `built` leaves.
    pub fn paid(&mut self, built: &RefundRequest) {
        if let Some(i) = self.refunds_due.iter().position(|refund| refund == built) {
            self.refunds_due.remove(i);
        }
    }

    /// Reorg: refunds whose payment's block was orphaned fall with it.
    pub fn truncate_to(&mut self, ancestor: BlockHeight) {
        self.refunds_due.retain(|refund| refund.height <= ancestor);
    }
}
