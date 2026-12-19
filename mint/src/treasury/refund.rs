use time::{OffsetDateTime, Timestamp};
use zcash_address::unified;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::BlockHeight;
use zcash_protocol::value::{Zatoshis, COIN};

use crate::note::Name;
use crate::EXPLORER;

pub const CHALLENGE_FEE: Zatoshis = Zatoshis::const_from_u64(100_000);

pub fn refund_output(paid: Zatoshis) -> Option<Zatoshis> {
    (paid - CHALLENGE_FEE).filter(|output| *output > Zatoshis::ZERO)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefundRequest {
    payment: TxId,
    recipient: unified::Address,
    amount: Zatoshis,
    name: Name,
    height: BlockHeight,
    note: String,
}

impl RefundRequest {
    pub fn payment(&self) -> TxId {
        self.payment
    }

    pub fn recipient(&self) -> &unified::Address {
        &self.recipient
    }

    pub fn amount(&self) -> Zatoshis {
        self.amount
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn height(&self) -> BlockHeight {
        self.height
    }

    pub fn note(&self) -> &str {
        &self.note
    }
}

#[derive(Clone, Debug, Default)]
pub struct RefundQueue {
    refunds_due: Vec<RefundRequest>,
}

impl RefundQueue {
    fn admit(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        refundable: Zatoshis,
        note: String,
    ) {
        let Some(amount) = refund_output(refundable) else {
            tracing::info!(
                %txid,
                name = %name.as_str(),
                refundable = refundable.into_u64(),
                note,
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
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "claim",
            format!(
                "Your claim for {n}.zec didn't go through because {n}.zec is protected and needs an access code."
            ),
        );
    }

    pub fn already_registered(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "claim",
            format!(
                "Your claim for {n}.zec didn't go through because {n}.zec is already registered."
            ),
        );
    }

    pub fn claim_came_first(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "claim",
            format!(
                "Your claim for {n}.zec didn't go through because another claim for {n}.zec came first."
            ),
        );
    }

    pub fn claim_underpaid(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        price: Zatoshis,
    ) {
        let n = name.as_str();
        let [costs, sent] = [price, paid].map(|zats| {
            let zats = zats.into_u64();
            if zats.is_multiple_of(COIN) {
                (zats / COIN).to_string()
            } else {
                format!("{}.{:08}", zats / COIN, zats % COIN)
                    .trim_end_matches('0')
                    .to_owned()
            }
        });
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "claim",
            format!(
                "Your claim for {n}.zec didn't go through because {n}.zec costs {costs} ZEC and you paid {sent} ZEC.",
            ),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn auction_not_started(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        start: BlockHeight,
        starts: Timestamp,
    ) {
        let n = name.as_str();
        let digits = u32::from(start).to_string();
        let block = digits
            .as_bytes()
            .rchunks(3)
            .rev()
            .map(|group| std::str::from_utf8(group).expect("digits are ASCII"))
            .collect::<Vec<_>>()
            .join(",");
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "purchase",
            format!(
                "Your purchase of {n}.zec didn't go through because the auction starts at block {block}, around {}.",
                utc(starts),
            ),
        );
    }

    pub fn reserved_by_another_buyer(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        until: Timestamp,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "purchase",
            format!(
                "Your purchase of {n}.zec didn't go through because another buyer reserved the name until {}.",
                utc(until),
            ),
        );
    }

    pub fn reserved_by_you(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        until: Timestamp,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "purchase",
            format!(
                "Your purchase of {n}.zec didn't go through because you already reserved the name until {}.",
                utc(until),
            ),
        );
    }

    pub fn already_bought(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "purchase",
            format!(
                "Your purchase of {n}.zec didn't go through because {n}.zec has already been bought."
            ),
        );
    }

    pub fn code_not_matched(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "request",
            format!(
                "Your request for {n}.zec didn't go through because the code you sent didn't match one the mint is waiting for. Check the code, and send it again once your request confirms."
            ),
        );
    }

    pub fn buy_in_progress(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "request",
            format!(
                "Your request for {n}.zec didn't go through because a buy of {n}.zec is in progress."
            ),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn renewal_underpaid(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        price: Zatoshis,
    ) {
        let n = name.as_str();
        let [costs, sent] = [price, paid].map(|zats| {
            let zats = zats.into_u64();
            if zats.is_multiple_of(COIN) {
                (zats / COIN).to_string()
            } else {
                format!("{}.{:08}", zats / COIN, zats % COIN)
                    .trim_end_matches('0')
                    .to_owned()
            }
        });
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "request",
            format!(
                "Your request for {n}.zec didn't go through because the renewal costs {costs} ZEC and you paid {sent} ZEC."
            ),
        );
    }

    pub fn not_authorized(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "request",
            format!(
                "Your request for {n}.zec didn't go through because {n}.zec has changed since you made it."
            ),
        );
    }

    pub fn request_came_first(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
    ) {
        let n = name.as_str();
        self.refuse(
            txid,
            recipient,
            name,
            height,
            paid,
            "request",
            format!(
                "Your request for {n}.zec didn't go through because another request for {n}.zec came first."
            ),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn refuse(
        &mut self,
        txid: TxId,
        recipient: &unified::Address,
        name: &Name,
        height: BlockHeight,
        paid: Zatoshis,
        what: &str,
        head: String,
    ) {
        let memo = format!(
            "{head}\n\n\
             Your {what} TxID: {txid}\n\n\
             {EXPLORER}?name={}\n\n\
             ZNS never asks for payment or codes in a memo you didn't request.",
            name.as_str(),
        );
        self.admit(txid, recipient, name, height, paid, memo);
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

    pub fn readmit(&mut self, refund: RefundRequest) {
        self.refunds_due.push(refund);
    }

    pub fn truncate_to(&mut self, ancestor: BlockHeight) {
        self.refunds_due.retain(|refund| refund.height <= ancestor);
    }
}

fn utc(at: Timestamp) -> String {
    let minute = (at.as_seconds() + 59).div_euclid(60) * 60;
    let at = OffsetDateTime::from(
        Timestamp::from_seconds(minute).expect("a time rounded up to its minute stays in range"),
    );
    let month = at.month().to_string();
    format!(
        "{} {} {} {:02}:{:02} UTC",
        at.day(),
        &month[..3],
        at.year(),
        at.hour(),
        at.minute(),
    )
}
