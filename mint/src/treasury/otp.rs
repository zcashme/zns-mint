//! OTP auth for locked names.
//!
use std::fmt;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::RngExt;
use subtle::ConstantTimeEq;
use time::{Duration, Timestamp};
use transparent::address::TransparentAddress;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::Parameters;
use zcash_protocol::memo::{Memo, MemoBytes};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::mint::sale::{self, Ask};
use crate::mint::{decode_controller_ua, Action, Name, Request, UnifiedAddress};

/// Thirty minutes; §5.3: D_OTP.
pub const D_OTP: i64 = 1800;

/// Wrong OTP responses tolerated per challenge (§5: the deployment
/// fixes the maximum number of verification attempts).
pub const MAX_ATTEMPTS: u32 = 6;

/// A six-digit one-time passcode.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OtpCode(u32);

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpCode(REDACTED)")
    }
}

impl OtpCode {
    /// Uniform random six digits.
    pub fn generate() -> Self {
        Self(UnwrapErr(SysRng).random_range(0..1_000_000))
    }

    /// The six ASCII digits.
    pub fn digits(&self) -> [u8; 6] {
        let mut digits = [0u8; 6];
        let mut n = self.0;
        for i in (0..6).rev() {
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        digits
    }

    /// Parses six ASCII digits.
    pub fn from_digits(digits: &[u8; 6]) -> Option<Self> {
        digits
            .iter()
            .try_fold(0u32, |n, &b| {
                b.is_ascii_digit().then(|| n * 10 + u32::from(b - b'0'))
            })
            .map(Self)
    }
}

/// A Respond as received: the Relay a controller sends back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtpMemo {
    pub code: OtpCode,
    pub name: Name,
    pub action: Action,
    pub ua: UnifiedAddress,
    /// The t1 and ask on a list or auction.
    pub terms: Option<(TransparentAddress, Ask)>,
}

impl OtpMemo {
    /// Decodes a Respond; claims never appear.
    pub(crate) fn decode<P: Parameters>(network: &P, memo: &MemoBytes) -> Option<Self> {
        let text = match Memo::try_from(memo).ok()? {
            Memo::Text(text) => text,
            _ => return None,
        };

        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() < 6 || parts[0] != "ZNS" || parts[1] != "otp" {
            return None;
        }

        let digits = parts[2].as_bytes();
        if digits.len() != 6 || !digits.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let code = OtpCode::from_digits(digits.try_into().ok()?)?;

        let name = Name::parse(parts[3])?;
        // A challenge is an update, a release, a list, or a delist.
        let action = Action::parse(parts[4]).filter(|action| {
            action.is_update()
                || action.is_release()
                || action.is_list()
                || action.is_delist()
                || action.is_auction()
        })?;

        // A list sentence carries the t1 and the price. An auction sentence
        // carries the t1 and the terms. The other verbs stay six fields.
        let (ua, terms) = if action.is_list() || action.is_auction() {
            if parts.len() != if action.is_list() { 8 } else { 11 } {
                return None;
            }
            let ua = decode_controller_ua(network, parts[5])?;
            let terms = sale::decode_terms(network, action, &mut parts[6..].iter().copied())?;
            (ua, Some(terms))
        } else {
            if parts.len() != 6 {
                return None;
            }
            (decode_controller_ua(network, parts[5])?, None)
        };

        Some(Self {
            code,
            name,
            action,
            ua,
            terms,
        })
    }
}

/// An open challenge for a request.
#[derive(Clone)]
pub struct OtpChallenge {
    pub request: Request,
    pub code: OtpCode,
    pub expires_at: Timestamp,
    pub attempts: u32,
    txid: TxId,
    controller: UnifiedAddress,
    relayed: bool,
}

impl OtpChallenge {
    /// Checks the code and counts a failure if it is wrong.
    fn attempt(&mut self, code: &OtpCode) -> bool {
        let correct = bool::from(self.code.0.ct_eq(&code.0));
        if !correct {
            self.attempts += 1;
        }
        correct
    }

    /// The challenge's Relay memo.
    pub fn encode<P: Parameters>(&self, network: &P) -> MemoBytes {
        let otp: String = self.code.digits().into_iter().map(char::from).collect();
        let name = self.request.name().as_str();
        let verb = self.request.action().as_str();
        let ua = self.request.ua().encode(network);
        let text = match &self.request {
            Request::List(listing) => {
                let terms = sale::encode_terms(network, &listing.pay_to, &listing.ask);
                format!("ZNS:otp:{otp}:{name}:{verb}:{ua}:{terms}")
            }
            _ => format!("ZNS:otp:{otp}:{name}:{verb}:{ua}"),
        };
        MemoBytes::from_bytes(text.as_bytes()).expect("a Relay is shorter than its Name Note")
    }

    /// `response` repeats the t1 and the price or auction terms this
    /// challenge names, and no others.
    pub fn same_terms(&self, response: &OtpMemo) -> bool {
        match &self.request {
            Request::List(listing) => response
                .terms
                .as_ref()
                .is_some_and(|(pay_to, ask)| *pay_to == listing.pay_to && *ask == listing.ask),
            Request::Claim { .. }
            | Request::Update { .. }
            | Request::Release { .. }
            | Request::Delist { .. }
            | Request::Buy { .. } => response.terms.is_none(),
        }
    }

    /// The request's txid.
    pub fn txid(&self) -> TxId {
        self.txid
    }

    /// Who the code went to, once relayed.
    pub fn controller(&self) -> &UnifiedAddress {
        &self.controller
    }

    /// Whether the code went out.
    pub fn is_relayed(&self) -> bool {
        self.relayed
    }

    /// `response` names this relayed challenge, whatever its code.
    fn named_by(&self, response: &OtpMemo) -> bool {
        self.relayed
            && self.request.name() == &response.name
            && self.request.action() == response.action
            && self.request.ua() == &response.ua
    }
}

/// Open challenges, in order.
#[derive(Clone, Default)]
pub struct OtpQueue {
    challenges: Vec<OtpChallenge>,
}

impl OtpQueue {
    /// A challenge for any request on `name` is open.
    pub fn holds_name(&self, name: &Name) -> bool {
        self.challenges
            .iter()
            .any(|challenge| challenge.request.name() == name)
    }

    /// The challenge for `request`, opened if none is.
    pub fn open(
        &mut self,
        request: Request,
        txid: TxId,
        controller: UnifiedAddress,
        mtp: Timestamp,
    ) -> OtpChallenge {
        if let Some(open) = self
            .challenges
            .iter()
            .find(|challenge| challenge.request == request)
        {
            return open.clone();
        }
        // A code names at most one open challenge, so a response can
        // never match two.
        let code = loop {
            let code = OtpCode::generate();
            if !self
                .challenges
                .iter()
                .any(|challenge| challenge.code == code)
            {
                break code;
            }
        };
        let challenge = OtpChallenge {
            request,
            code,
            expires_at: mtp + Duration::seconds(D_OTP),
            attempts: 0,
            txid,
            controller,
            relayed: false,
        };
        self.challenges.push(challenge.clone());
        challenge
    }

    /// `request` is now paid by `txid`.
    pub fn paid_by(&mut self, request: &Request, txid: TxId) {
        if let Some(challenge) = self
            .challenges
            .iter_mut()
            .find(|challenge| challenge.request == *request)
        {
            challenge.txid = txid;
        }
    }

    /// The code for `request` went to `controller`.
    pub fn relayed(&mut self, request: &Request, controller: &UnifiedAddress) {
        for challenge in &mut self.challenges {
            if challenge.request == *request {
                challenge.controller = controller.clone();
                challenge.relayed = true;
            }
        }
    }

    /// Every open challenge.
    pub fn iter(&self) -> impl Iterator<Item = &OtpChallenge> {
        self.challenges.iter()
    }

    /// Challenges whose code has not gone out.
    pub fn unsent(&self) -> Vec<OtpChallenge> {
        self.challenges
            .iter()
            .filter(|challenge| !challenge.relayed)
            .cloned()
            .collect()
    }

    /// The relayed challenge `response`'s code answers.
    pub fn answered_by(&self, response: &OtpMemo) -> Option<&OtpChallenge> {
        self.challenges.iter().find(|challenge| {
            challenge.named_by(response) && bool::from(challenge.code.0.ct_eq(&response.code.0))
        })
    }

    /// Removes the challenge `response` answers. A wrong code counts a try.
    pub fn answer(&mut self, response: &OtpMemo) -> Option<OtpChallenge> {
        let right = self.challenges.iter().position(|challenge| {
            challenge.named_by(response)
                && bool::from(challenge.code.0.ct_eq(&response.code.0))
                && challenge.same_terms(response)
        });
        if let Some(index) = right {
            return Some(self.challenges.remove(index));
        }
        self.challenges.retain_mut(|challenge| {
            if !challenge.named_by(response) {
                return true;
            }
            challenge.attempt(&response.code) || challenge.attempts < MAX_ATTEMPTS
        });
        None
    }

    /// Removes and returns challenges expired by `mtp`.
    pub fn expire(&mut self, mtp: Timestamp) -> Vec<OtpChallenge> {
        let (live, expired) = std::mem::take(&mut self.challenges)
            .into_iter()
            .partition(|challenge| mtp < challenge.expires_at);
        self.challenges = live;
        expired
    }

    /// Removes every challenge for `name`.
    pub fn remove(&mut self, name: &Name) {
        self.challenges
            .retain(|challenge| challenge.request.name() != name);
    }
}
