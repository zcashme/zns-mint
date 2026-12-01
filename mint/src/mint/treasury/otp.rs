//! OTP auth for locked names.
//!
use rand::RngExt;
use subtle::ConstantTimeEq;
use time::{Duration, Timestamp};
use zcash_primitives::transaction::TxId;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::mint::sale::Ask;
use crate::mint::{Name, OtpMemo, Request, UnifiedAddress};

/// Thirty minutes; §5.3: D_OTP.
pub const D_OTP: i64 = 1800;

/// Wrong OTP responses tolerated per challenge (§5: the deployment
/// fixes the maximum number of verification attempts).
pub const MAX_ATTEMPTS: u32 = 6;

/// A six-digit one-time passcode.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OtpCode(u32);

impl std::fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OtpCode(REDACTED)")
    }
}

impl OtpCode {
    /// Uniform random six digits.
    pub fn generate() -> Self {
        Self(rand::rand_core::UnwrapErr(rand::rngs::SysRng).random_range(0..1_000_000))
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
        let s = std::str::from_utf8(digits).ok()?;
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok().map(Self)
    }
}

/// An issued, pending challenge: the request it answers, and the
/// code that answers it.
#[derive(Clone)]
pub struct OtpChallenge {
    pub request: Request,
    pub code: OtpCode,
    pub expires_at: Timestamp,
    pub attempts: u32,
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

    /// The controller-facing projection. A list challenge carries the
    /// t1 and the price or the auction terms she is authorizing.
    pub fn memo(&self) -> OtpMemo {
        let (listing, auction) = match &self.request {
            Request::List(listed) => match &listed.ask {
                Ask::Flat(price) => (Some((listed.pay_to, *price)), None),
                Ask::Dutch(terms) => (None, Some((listed.pay_to, terms.clone()))),
            },
            Request::Claim { .. }
            | Request::Update { .. }
            | Request::Release { .. }
            | Request::Delist { .. }
            | Request::Buy { .. } => (None, None),
        };
        OtpMemo {
            code: self.code.clone(),
            name: self.request.name().clone(),
            action: self.request.action(),
            ua: self.request.ua().clone(),
            listing,
            auction,
        }
    }

    /// `response` repeats the t1 and the price or auction terms this
    /// challenge names, and no others.
    pub fn same_terms(&self, response: &OtpMemo) -> bool {
        match &self.request {
            Request::List(listing) => match &listing.ask {
                Ask::Flat(price) => {
                    response.auction.is_none()
                        && response.listing.as_ref().is_some_and(|(pay_to, quoted)| {
                            *pay_to == listing.pay_to && quoted == price
                        })
                }
                Ask::Dutch(terms) => response
                    .auction
                    .as_ref()
                    .is_some_and(|(pay_to, quoted)| *pay_to == listing.pay_to && quoted == terms),
            },
            Request::Claim { .. }
            | Request::Update { .. }
            | Request::Release { .. }
            | Request::Delist { .. }
            | Request::Buy { .. } => response.listing.is_none() && response.auction.is_none(),
        }
    }
}

/// Lifecycle state for a pending challenge entry.
#[derive(Clone)]
enum ChallengeState {
    /// Seen, its challenge memo not yet accepted by the node.
    Requested,
    /// The node accepted the challenge memo, sent to this controller; an
    /// OTP response may arrive. Only the controller can read the code, so
    /// a response that carries it was paid by the controller.
    Relayed(Box<UnifiedAddress>),
}

/// Issued challenges, in order, each with the txid of the request it
/// answers. Every challenge was issued against its name's current
/// record: the run loop drops a name's challenges when it admits a
/// transition for that name.
#[derive(Clone)]
pub struct OtpQueue {
    challenges: Vec<(OtpChallenge, ChallengeState, TxId)>,
}

impl Default for OtpQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl OtpQueue {
    pub fn new() -> Self {
        Self {
            challenges: Vec::new(),
        }
    }

    /// Opens and returns a challenge for `request`, its code unique among
    /// those a response could also name. A live one instead takes `txid`,
    /// so a mined repeat backs a code whose request never landed.
    pub fn admit(&mut self, request: Request, txid: TxId, mtp: Timestamp) -> Option<OtpChallenge> {
        if let Some((_, _, backing)) = self
            .challenges
            .iter_mut()
            .find(|(challenge, _, _)| challenge.request == request)
        {
            *backing = txid;
            return None;
        }
        let code = loop {
            let code = OtpCode::generate();
            if !self.challenges.iter().any(|(challenge, _, _)| {
                challenge.request.name() == request.name()
                    && challenge.request.action() == request.action()
                    && challenge.request.ua() == request.ua()
                    && challenge.code == code
            }) {
                break code;
            }
        };
        let challenge = OtpChallenge {
            request,
            code,
            expires_at: mtp + Duration::seconds(D_OTP),
            attempts: 0,
        };
        self.challenges
            .push((challenge.clone(), ChallengeState::Requested, txid));
        Some(challenge)
    }

    /// A challenge for any request on `name` is live.
    pub fn holds_name(&self, name: &Name) -> bool {
        self.challenges
            .iter()
            .any(|(challenge, _, _)| challenge.request.name() == name)
    }

    /// Points a live challenge for `request` at `txid`. A request with
    /// no challenge is left alone.
    pub fn rebind(&mut self, request: &Request, txid: TxId) {
        if let Some((_, _, backing)) = self
            .challenges
            .iter_mut()
            .find(|(challenge, _, _)| challenge.request == *request)
        {
            *backing = txid;
        }
    }

    /// The txid a relayed challenge with this code would spend, and the
    /// controller the code went to. The challenge stays.
    pub fn backing(&self, response: &OtpMemo) -> Option<(TxId, &UnifiedAddress)> {
        self.challenges.iter().find_map(|(challenge, state, txid)| {
            let ChallengeState::Relayed(controller) = state else {
                return None;
            };
            (challenge.request.name() == &response.name
                && challenge.request.action() == response.action
                && challenge.request.ua() == &response.ua
                && bool::from(challenge.code.0.ct_eq(&response.code.0)))
            .then_some((*txid, &**controller))
        })
    }

    /// The node accepted `relayed`'s memo, sent to `controller`.
    pub fn challenge_issued(&mut self, relayed: &OtpChallenge, controller: &UnifiedAddress) {
        for (challenge, state, _) in &mut self.challenges {
            if challenge.request == relayed.request {
                *state = ChallengeState::Relayed(Box::new(controller.clone()));
            }
        }
    }

    /// Challenges not yet relayed.
    pub fn requested(&self) -> Vec<OtpChallenge> {
        self.challenges
            .iter()
            .filter(|(_, state, _)| matches!(state, ChallengeState::Requested))
            .map(|(challenge, _, _)| challenge.clone())
            .collect()
    }

    /// Drops every challenge whose window closed by `mtp`, and returns
    /// the request txid of each dropped challenge that was relayed. A
    /// relayed challenge whose request never mined is a dead relay.
    pub fn expire(&mut self, mtp: Timestamp) -> Vec<TxId> {
        let mut relayed = Vec::new();
        self.challenges.retain(|(challenge, state, txid)| {
            let live = mtp < challenge.expires_at;
            if !live && matches!(state, ChallengeState::Relayed(_)) {
                relayed.push(*txid);
            }
            live
        });
        relayed
    }

    /// Drops every challenge for `name`, once a transition is admitted.
    pub fn drop_challenges(&mut self, name: &Name) {
        self.challenges
            .retain(|(challenge, _, _)| challenge.request.name() != name);
    }

    /// The right code, with the terms the challenge names, removes and
    /// returns its challenge, with the controller the code went to.
    /// A wrong one counts against every relayed challenge the response
    /// names.
    pub fn complete(&mut self, response: &OtpMemo) -> Option<(OtpChallenge, UnifiedAddress)> {
        let named = |challenge: &OtpChallenge, state: &ChallengeState| {
            matches!(state, ChallengeState::Relayed(_))
                && challenge.request.name() == &response.name
                && challenge.request.action() == response.action
                && challenge.request.ua() == &response.ua
        };
        let right =
            self.challenges
                .iter()
                .enumerate()
                .find_map(|(index, (challenge, state, _))| {
                    let ChallengeState::Relayed(controller) = state else {
                        return None;
                    };
                    (named(challenge, state)
                        && bool::from(challenge.code.0.ct_eq(&response.code.0))
                        && challenge.same_terms(response))
                    .then(|| (index, (**controller).clone()))
                });
        if let Some((index, controller)) = right {
            let (challenge, _, _) = self.challenges.remove(index);
            return Some((challenge, controller));
        }
        self.challenges.retain_mut(|(challenge, state, _)| {
            if !named(challenge, state) {
                return true;
            }
            challenge.attempt(&response.code) || challenge.attempts < MAX_ATTEMPTS
        });
        None
    }

    /// The name of every challenge still awaiting relay, borrowed.
    pub fn unrelayed(&self) -> impl Iterator<Item = &Name> {
        self.challenges
            .iter()
            .filter(|(_, state, _)| matches!(state, ChallengeState::Requested))
            .map(|(challenge, _, _)| challenge.request.name())
    }

    /// The name of every relayed challenge, awaiting its response.
    pub fn relayed(&self) -> impl Iterator<Item = &Name> {
        self.challenges
            .iter()
            .filter(|(_, state, _)| matches!(state, ChallengeState::Relayed(_)))
            .map(|(challenge, _, _)| challenge.request.name())
    }
}
