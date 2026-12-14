use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::Zatoshis;

use crate::note::Name;
use crate::registry::listing::encode_zec;
use crate::EXPLORER;

pub const CHALLENGE_FEE: Zatoshis = Zatoshis::const_from_u64(100_000);

pub fn refund_output(paid: Zatoshis) -> Option<Zatoshis> {
    (paid - CHALLENGE_FEE).filter(|output| *output > Zatoshis::ZERO)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefundRequest {
    payment: TxId,
    recipient: UnifiedAddress,
    amount: Zatoshis,
    name: Name,
    height: BlockHeight,
    note: Option<String>,
}

impl RefundRequest {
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

    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }
}

#[derive(Clone, Debug, Default)]
pub struct RefundQueue {
    refunds_due: Vec<RefundRequest>,
}

impl RefundQueue {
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

    pub fn needs_access_code(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse_claim(
            txid,
            recipient,
            name,
            height,
            paid,
            format!(
                "Your claim for {n}.zec didn't go through because {n}.zec is protected and needs an access code."
            ),
        );
    }

    pub fn already_registered(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse_claim(
            txid,
            recipient,
            name,
            height,
            paid,
            format!(
                "Your claim for {n}.zec didn't go through because {n}.zec is already registered."
            ),
        );
    }

    pub fn claim_came_first(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse_claim(
            txid,
            recipient,
            name,
            height,
            paid,
            format!(
                "Your claim for {n}.zec didn't go through because another claim for {n}.zec came first."
            ),
        );
    }

    pub fn claim_underpaid(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        price: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse_claim(
            txid,
            recipient,
            name,
            height,
            paid,
            format!(
                "Your claim for {n}.zec didn't go through because {n}.zec costs {} ZEC and you paid {} ZEC.",
                encode_zec(price),
                encode_zec(paid),
            ),
        );
    }

    fn refuse_claim(
        &mut self,
        txid: TxId,
        recipient: &UnifiedAddress,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        head: String,
    ) {
        let memo = format!(
            "{head}\n\n\
             Your claim TxID: {txid}\n\n\
             {EXPLORER}?name={}\n\n\
             ZNS never asks for payment or codes in a memo you didn't request.",
            name.as_str(),
        );
        self.admit_with_note(txid, recipient, name, height, paid, Some(memo));
    }

    pub fn due(&self, tip: BlockHeight) -> Vec<RefundRequest> {
        self.refunds_due
            .iter()
            .filter(|refund| refund.height < tip)
            .cloned()
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.refunds_due.is_empty()
    }

    pub fn paid(&mut self, built: &RefundRequest) {
        if let Some(i) = self.refunds_due.iter().position(|refund| refund == built) {
            self.refunds_due.remove(i);
        }
    }

    pub fn truncate_to(&mut self, ancestor: BlockHeight) {
        self.refunds_due.retain(|refund| refund.height <= ancestor);
    }
}
