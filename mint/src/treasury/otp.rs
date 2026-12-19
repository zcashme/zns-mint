use std::fmt;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::RngExt;
use subtle::ConstantTimeEq;
use time::{Duration, Timestamp};
use transparent::address::TransparentAddress;
use zcash_address::unified::{self, Encoding as _};
use zcash_keys::address::Address;
use zcash_keys::encoding::encode_transparent_address_p;
use zcash_primitives::transaction::TxId;
use zcash_protocol::consensus::Parameters;
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::{Zatoshis, COIN};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::note::request::Request;
use crate::note::{decode_controller_ua, Name};
use crate::registry::listing::AuctionTerms;

pub const D_OTP: i64 = 1800;

pub const MAX_ATTEMPTS: u32 = 6;

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OtpCode(u32);

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpCode(REDACTED)")
    }
}

impl OtpCode {
    pub fn generate() -> Self {
        Self(UnwrapErr(SysRng).random_range(0..1_000_000))
    }

    pub fn digits(&self) -> [u8; 6] {
        let mut digits = [0u8; 6];
        let mut n = self.0;
        for i in (0..6).rev() {
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
        digits
    }
}

pub enum Response {
    Update {
        name: Name,
        ua: unified::Address,
    },
    Release {
        name: Name,
        ua: unified::Address,
    },
    List {
        name: Name,
        ua: unified::Address,
        pay_to: TransparentAddress,
        price: Zatoshis,
    },
    Auction {
        name: Name,
        ua: unified::Address,
        pay_to: TransparentAddress,
        terms: AuctionTerms,
    },
    Delist {
        name: Name,
        ua: unified::Address,
    },
}

impl Response {
    pub fn name(&self) -> &Name {
        match self {
            Response::Update { name, .. }
            | Response::Release { name, .. }
            | Response::List { name, .. }
            | Response::Auction { name, .. }
            | Response::Delist { name, .. } => name,
        }
    }

    pub fn ua(&self) -> &unified::Address {
        match self {
            Response::Update { ua, .. }
            | Response::Release { ua, .. }
            | Response::List { ua, .. }
            | Response::Auction { ua, .. }
            | Response::Delist { ua, .. } => ua,
        }
    }
}

pub fn read_response<P: Parameters>(network: &P, memo: &MemoBytes) -> Option<(OtpCode, Response)> {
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
    let code = OtpCode(
        digits
            .iter()
            .fold(0u32, |n, &b| n * 10 + u32::from(b - b'0')),
    );

    let name = Name::parse(parts[3])?;
    let controller = || {
        if parts.len() != 6 {
            return None;
        }
        decode_controller_ua(network, parts[5])
    };

    let response = match parts[4] {
        "update" => Response::Update {
            name,
            ua: controller()?,
        },
        "release" => Response::Release {
            name,
            ua: controller()?,
        },
        "delist" => Response::Delist {
            name,
            ua: controller()?,
        },
        "list" => {
            let [_, _, _, _, _, ua, pay_to, price] = parts[..] else {
                return None;
            };
            let ua = decode_controller_ua(network, ua)?;
            let Address::Transparent(pay_to @ TransparentAddress::PublicKeyHash(_)) =
                Address::decode(network, pay_to)?
            else {
                return None;
            };
            let (whole, frac) = price.split_once('.').unwrap_or((price, ""));
            if whole.is_empty()
                || (whole.len() > 1 && whole.starts_with('0'))
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || frac.len() > 8
                || !frac.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let frac_zats: u64 = if frac.is_empty() {
                0
            } else {
                format!("{frac:0<8}").parse().ok()?
            };
            let price = Zatoshis::from_u64(
                whole
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(COIN)?
                    .checked_add(frac_zats)?,
            )
            .ok()?;
            Response::List {
                name,
                ua,
                pay_to,
                price,
            }
        }
        "auction" => {
            let [_, _, _, _, _, ua, pay_to, ref terms @ ..] = parts[..] else {
                return None;
            };
            if terms.len() != 4 {
                return None;
            }
            let ua = decode_controller_ua(network, ua)?;
            let Address::Transparent(pay_to @ TransparentAddress::PublicKeyHash(_)) =
                Address::decode(network, pay_to)?
            else {
                return None;
            };
            Response::Auction {
                name,
                ua,
                pay_to,
                terms: AuctionTerms::decode(&mut terms.iter().copied())?,
            }
        }
        _ => return None,
    };

    Some((code, response))
}

#[derive(Clone)]
pub struct OtpChallenge {
    pub request: Request,
    pub code: OtpCode,
    pub expires_at: Timestamp,
    pub attempts: u32,
    txid: TxId,
    controller: unified::Address,
    relayed: bool,
    mined: bool,
}

impl OtpChallenge {
    pub fn encode<P: Parameters>(&self, network: &P) -> MemoBytes {
        let otp: String = self.code.digits().into_iter().map(char::from).collect();
        let name = self.request.name().as_str();
        let ua = self.request.ua().encode(&network.network_type());
        let text = match &self.request {
            Request::Claim { .. } => format!("ZNS:otp:{otp}:{name}:claim:{ua}"),
            Request::Update { .. } => format!("ZNS:otp:{otp}:{name}:update:{ua}"),
            Request::Release { .. } => format!("ZNS:otp:{otp}:{name}:release:{ua}"),
            Request::List { pay_to, price, .. } => format!(
                "ZNS:otp:{otp}:{name}:list:{ua}:{}:{}",
                encode_transparent_address_p(network, pay_to),
                {
                    let zats = price.into_u64();
                    if zats.is_multiple_of(COIN) {
                        (zats / COIN).to_string()
                    } else {
                        format!("{}.{:08}", zats / COIN, zats % COIN)
                            .trim_end_matches('0')
                            .to_owned()
                    }
                },
            ),
            Request::Auction { pay_to, terms, .. } => format!(
                "ZNS:otp:{otp}:{name}:auction:{ua}:{}:{}",
                encode_transparent_address_p(network, pay_to),
                terms.encode(),
            ),
            Request::Delist { .. } => format!("ZNS:otp:{otp}:{name}:delist:{ua}"),
            Request::Buy { .. } => format!("ZNS:otp:{otp}:{name}:sale:{ua}"),
        };
        MemoBytes::from_bytes(text.as_bytes()).expect("a Relay is shorter than its Name Note")
    }

    pub fn txid(&self) -> TxId {
        self.txid
    }

    pub fn controller(&self) -> &unified::Address {
        &self.controller
    }

    pub fn is_relayed(&self) -> bool {
        self.relayed
    }

    fn is_for(&self, request: &Request) -> bool {
        self.request.same_challenge(request)
    }

    fn answered_as(&self, response: &Response) -> bool {
        self.relayed
            && match (&self.request, response) {
                (Request::Update { name, ua, .. }, Response::Update { name: n, ua: u })
                | (Request::Release { name, ua }, Response::Release { name: n, ua: u })
                | (Request::Delist { name, ua }, Response::Delist { name: n, ua: u }) => {
                    name == n && ua == u
                }
                (
                    Request::List {
                        name,
                        ua,
                        pay_to,
                        price,
                    },
                    Response::List {
                        name: n,
                        ua: u,
                        pay_to: p,
                        price: q,
                    },
                ) => name == n && ua == u && pay_to == p && price == q,
                (
                    Request::Auction {
                        name,
                        ua,
                        pay_to,
                        terms,
                    },
                    Response::Auction {
                        name: n,
                        ua: u,
                        pay_to: p,
                        terms: t,
                    },
                ) => name == n && ua == u && pay_to == p && terms == t,
                _ => false,
            }
    }
}

#[derive(Clone, Default)]
pub struct OtpQueue {
    challenges: Vec<OtpChallenge>,
}

impl OtpQueue {
    pub fn holds_name(&self, name: &Name) -> bool {
        self.challenges
            .iter()
            .any(|challenge| challenge.request.name() == name)
    }

    pub fn open(
        &mut self,
        request: Request,
        txid: TxId,
        controller: unified::Address,
        mtp: Timestamp,
    ) -> OtpChallenge {
        if let Some(open) = self
            .challenges
            .iter()
            .find(|challenge| challenge.is_for(&request))
        {
            return open.clone();
        }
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
            mined: false,
        };
        self.challenges.push(challenge.clone());
        challenge
    }

    pub fn paid_by(&mut self, request: &Request, txid: TxId) {
        if let Some(challenge) = self
            .challenges
            .iter_mut()
            .find(|challenge| challenge.is_for(request))
        {
            challenge.txid = txid;
            challenge.mined = true;
        }
    }

    pub fn relayed(&mut self, request: &Request, controller: &unified::Address) {
        for challenge in &mut self.challenges {
            if challenge.is_for(request) {
                challenge.controller = controller.clone();
                challenge.relayed = true;
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &OtpChallenge> {
        self.challenges.iter()
    }

    pub fn unsent(&self) -> Vec<OtpChallenge> {
        self.challenges
            .iter()
            .filter(|challenge| !challenge.relayed)
            .cloned()
            .collect()
    }

    pub fn answer<P: Parameters>(&mut self, network: &P, memo: &MemoBytes) -> Option<OtpChallenge> {
        let (code, response) = read_response(network, memo)?;
        let index = self
            .challenges
            .iter()
            .position(|challenge| challenge.answered_as(&response))?;
        let challenge = &mut self.challenges[index];
        if bool::from(challenge.code.0.ct_eq(&code.0)) {
            return challenge.mined.then(|| self.challenges.remove(index));
        }
        challenge.attempts += 1;
        if challenge.attempts >= MAX_ATTEMPTS {
            self.challenges.remove(index);
        }
        None
    }

    pub fn expire(&mut self, mtp: Timestamp) -> Vec<OtpChallenge> {
        let (live, expired) = std::mem::take(&mut self.challenges)
            .into_iter()
            .partition(|challenge| mtp < challenge.expires_at);
        self.challenges = live;
        expired
    }

    pub fn remove(&mut self, name: &Name) {
        self.challenges
            .retain(|challenge| challenge.request.name() != name);
    }
}
