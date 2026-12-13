use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::time::Duration;
use std::{fmt, str};

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::CONTENT_RANGE;
use hyper::{Request, Uri};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer};
use serde_json::{Error as JsonError, Value};
use subtle::ConstantTimeEq;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, Timestamp};
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zns_canon::access_code::{self, purpose_key};

use crate::boot::HttpsClient;
use crate::note::Name;

const PROTECTION_HOST: &str = "https://cclrkfymckyjfufvqedr.supabase.co";

const PROTECTION_TABLE: &str = "zn_names";

const PROTECTION_PUBLISHABLE_KEY: &str = "sb_publishable_eRyX0Z5CY3bHm11iCFoZRA_-u2WgStF";

const FETCH_TIMEOUT: Duration = Duration::from_secs(3);

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

fn protection_rest_url() -> String {
    format!("{PROTECTION_HOST}/rest/v1/{PROTECTION_TABLE}")
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AccessCode(u32);

impl fmt::Debug for AccessCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessCode(REDACTED)")
    }
}

impl AccessCode {
    pub fn parse(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 6 || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        str::from_utf8(bytes).ok()?.parse::<u32>().ok().map(Self)
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionStatus {
    Unprotected,
    WithExpiry(Timestamp),
    Forever,
}

#[derive(Deserialize)]
pub struct ProtectedRow {
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    pub expiry_at: Option<Timestamp>,
}

fn deserialize_optional_timestamp<'de, D>(deserializer: D) -> Result<Option<Timestamp>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<String> = Option::deserialize(deserializer)?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let dt = OffsetDateTime::parse(&raw, &Rfc3339).map_err(DeError::custom)?;
    let ts = Timestamp::from_seconds(dt.unix_timestamp()).map_err(DeError::custom)?;
    Ok(Some(ts))
}

#[derive(Clone, Debug)]
pub struct ProtectedNames(BTreeMap<Name, ProtectionStatus>);

impl ProtectedNames {
    pub fn status(&self, name: &Name) -> ProtectionStatus {
        self.0
            .get(name)
            .copied()
            .unwrap_or(ProtectionStatus::Unprotected)
    }

    pub fn is_protected(&self, name: &Name, mtp: Timestamp) -> bool {
        match self.status(name) {
            ProtectionStatus::Unprotected => false,
            ProtectionStatus::Forever => true,
            ProtectionStatus::WithExpiry(ts) => mtp < ts,
        }
    }

    pub fn from_rows(self, rows: impl IntoIterator<Item = ProtectedRow>) -> Self {
        let mut map = self.0;
        for row in rows {
            let Some(name) = Name::parse(&row.name) else {
                tracing::warn!(
                    name = %row.name,
                    "protected name does not parse; skipping it"
                );
                continue;
            };
            let status = match row.expiry_at {
                Some(ts) => ProtectionStatus::WithExpiry(ts),
                None => ProtectionStatus::Forever,
            };
            match map.entry(name) {
                Entry::Vacant(entry) => {
                    entry.insert(status);
                }
                Entry::Occupied(mut entry) => {
                    let strongest = match (*entry.get(), status) {
                        (ProtectionStatus::Forever, _) | (_, ProtectionStatus::Forever) => {
                            ProtectionStatus::Forever
                        }
                        (ProtectionStatus::WithExpiry(have), ProtectionStatus::WithExpiry(got)) => {
                            ProtectionStatus::WithExpiry(have.max(got))
                        }
                        (ProtectionStatus::Unprotected, _) | (_, ProtectionStatus::Unprotected) => {
                            unreachable!("Unprotected is never stored")
                        }
                    };
                    entry.insert(strongest);
                }
            };
        }
        Self(map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FetchError {
    #[error("read failed")]
    Unavailable,
    #[error("read could not be confirmed complete")]
    Unconfirmed,
}

pub async fn fetch(client: &HttpsClient) -> Result<ProtectedNames, FetchError> {
    let (rows, landed, total) = fetch_rows(client).await.ok_or(FetchError::Unavailable)?;
    complete(rows, landed, total)
}

fn complete(
    rows: Vec<ProtectedRow>,
    landed: usize,
    total: Option<usize>,
) -> Result<ProtectedNames, FetchError> {
    match total {
        Some(total) if total == landed => {
            let table = ProtectedNames(BTreeMap::new()).from_rows(rows);
            tracing::debug!(rows = landed, "protected-names fetch: table loaded");
            Ok(table)
        }
        Some(total) => {
            tracing::warn!(
                counted = total,
                read = landed,
                "protected-names fetch did not return every counted row"
            );
            Err(FetchError::Unconfirmed)
        }
        None => {
            tracing::warn!("protected-names fetch: row count missing");
            Err(FetchError::Unconfirmed)
        }
    }
}

fn decode_rows(body: &[u8]) -> Result<(Vec<ProtectedRow>, usize), JsonError> {
    let values: Vec<Value> = serde_json::from_slice(body)?;
    let landed = values.len();
    let mut rows = Vec::with_capacity(landed);
    for value in values {
        match serde_json::from_value(value) {
            Ok(row) => rows.push(row),
            Err(error) => tracing::warn!(%error, "protected-names row did not decode; skipping it"),
        }
    }
    Ok((rows, landed))
}

async fn fetch_rows(client: &HttpsClient) -> Option<(Vec<ProtectedRow>, usize, Option<usize>)> {
    let url = format!("{}?select=name,expiry_at", protection_rest_url());
    let uri: Uri = url.parse().ok()?;
    let request = Request::builder()
        .uri(uri)
        .header("accept", "application/json")
        .header("apikey", PROTECTION_PUBLISHABLE_KEY)
        .header("prefer", "count=exact")
        .body(Empty::<Bytes>::default())
        .ok()?;
    let read = timeout(FETCH_TIMEOUT, async {
        let response = client.request(request).await.ok()?;
        let status = response.status();
        if !status.is_success() {
            tracing::warn!(%status, "protected-names fetch: non-success status");
            return None;
        }
        let total = response
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit('/').next())
            .and_then(|value| value.parse::<usize>().ok());
        let body = Limited::new(response.into_body(), MAX_BODY_BYTES)
            .collect()
            .await
            .inspect_err(|error| {
                tracing::warn!(
                    ?error,
                    "protected-names fetch: body unreadable or over the size cap"
                )
            })
            .ok()?
            .to_bytes();
        match decode_rows(&body) {
            Ok((rows, landed)) => Some((rows, landed, total)),
            Err(error) => {
                tracing::warn!(%error, "protected-names fetch: json parse failed");
                None
            }
        }
    })
    .await;
    read.unwrap_or_else(|_| {
        tracing::warn!("protected-names fetch: timed out");
        None
    })
}

#[derive(Clone)]
pub struct AccessCodeDerivationKey(Zeroizing<[u8; 32]>);

impl AccessCodeDerivationKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(purpose_key(seed))
    }

    pub fn derive(&self, name: &Name) -> AccessCode {
        AccessCode(access_code::code(&self.0, name.as_str()))
    }

    pub fn accepts(&self, name: &Name, offered: Option<&AccessCode>) -> bool {
        match offered {
            Some(offered) => self.derive(name).ct_eq(offered),
            None => false,
        }
    }
}
