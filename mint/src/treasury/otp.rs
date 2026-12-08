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
}

/// Lifecycle state for a pending challenge entry.
#[derive(Clone)]
enum ChallengeState {
    /// Seen, its challenge memo not yet accepted by the node.
    Requested,
    /// The node accepted the challenge memo, sent to this controller; an
    /// OTP response may arrive. Only the controller can read the code, so
    /// a response that carries it is refunded to the controller.
    Relayed(Box<UnifiedAddress>),
}

/// Issued challenges, in order, each with the txid of the request it
/// answers. Every challenge was issued against its name's current
/// record: the run loop drops a name's challenges when it admits a
/// transition for that name.
#[derive(Clone, Default)]
pub struct OtpQueue {
    challenges: Vec<(OtpChallenge, ChallengeState, TxId)>,
}

impl OtpQueue {
    /// Opens and returns a challenge for `request`, its code unique among
    /// live challenges. A live one instead takes `txid`, so a mined repeat
    /// backs a code whose request never landed.
    pub fn admit(&mut self, request: Request, txid: TxId, mtp: Timestamp) -> Option<OtpChallenge> {
        if let Some((_, _, backing)) = self
            .challenges
            .iter_mut()
            .find(|(challenge, _, _)| challenge.request == request)
        {
            *backing = txid;
            return None;
        }
        // A code names at most one live challenge, so a response can
        // never match two.
        let code = loop {
            let code = OtpCode::generate();
            if !self
                .challenges
                .iter()
                .any(|(challenge, _, _)| challenge.code == code)
            {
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
