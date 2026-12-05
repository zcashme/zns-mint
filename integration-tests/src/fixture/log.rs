//! Reading the mint's log: the lines both scenarios wait on, and their
//! `key=value` fields.
//!
//! A line is only a sign of progress or an early, clearer failure. Verdicts
//! come from the chain.

/// `log` from byte `mark` on: what the mint wrote since the caller marked it.
pub(crate) fn tail(log: &str, mark: usize) -> &str {
    log.get(mark..).unwrap_or("")
}

/// Whether the mint logged a FATAL line.
pub(crate) fn fatal(log: &str) -> bool {
    log.lines().any(|line| strip_ansi(line).contains("FATAL"))
}

/// The lines the mint writes, with the payment's `txid=`, when it turns a
/// claim or a request away.
const REFUSALS: &[&str] = &[
    // A claim kept: quoted above the money supply, a wrong access code, or
    // not authorized by the registry. Also any refund too small to send.
    "payment kept",
    // A claim refunded: underpaid, the name not free, or a protected name
    // without its code.
    "payment refund",
    // An update or release request turned away.
    "challenge not authorized",
    "challenge kept",
    "below the challenge fee",
    // A memo the mint does not read as a request.
    "non-request payment",
];

/// The mint's line turning away the claim or request paid by `txid`, if it
/// wrote one.
///
/// Not for an OTP echo. A successful release, or update that buys no term,
/// refunds the echo, or keeps it when the refund is too small to send. Only
/// the chain says whether an echo worked.
pub(crate) fn refused(log: &str, txid: &str) -> Option<String> {
    line_for(log, txid, REFUSALS)
}

/// The mint's `non-request payment` line for the payment `txid`, if it
/// wrote one: the memo was not a request the mint reads.
pub(crate) fn non_request(log: &str, txid: &str) -> Option<String> {
    line_for(log, txid, &["non-request payment"])
}

/// The mint's `payment refund` line for the payment `txid`, if it wrote one.
pub(crate) fn refund(log: &str, txid: &str) -> Option<String> {
    line_for(log, txid, &["payment refund"])
}

fn line_for(log: &str, txid: &str, messages: &[&str]) -> Option<String> {
    log.lines().map(strip_ansi).find(|line| {
        field_is(line, "txid", txid) && messages.iter().any(|message| line.contains(message))
    })
}

/// Every txid the mint logged `NameNote order sent` with for `name` and
/// `action`, oldest first. An order that expires unmined is sent again.
pub(crate) fn name_notes_sent(log: &str, name: &str, action: &str) -> Vec<String> {
    txids(log, "NameNote order sent", name, action)
}

/// The txid of the latest `controller challenged` for `name` and `action`.
pub(crate) fn challenge_relayed(log: &str, name: &str, action: &str) -> Option<String> {
    txids(log, "controller challenged", name, action).pop()
}

fn txids(log: &str, message: &str, name: &str, action: &str) -> Vec<String> {
    log.lines()
        .map(strip_ansi)
        .filter(|line| {
            line.contains(message)
                && field_is(line, "name", name)
                && field_is(line, "action", action)
        })
        .filter_map(|line| txid_field(&line))
        .collect()
}

/// The value of the `key=value` token on `line`, without quotes.
pub(crate) fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace().find_map(|token| {
        let value = token.strip_prefix(key)?.strip_prefix('=')?;
        Some(value.trim_end_matches(',').trim_matches('"'))
    })
}

pub(crate) fn field_is(line: &str, key: &str, value: &str) -> bool {
    field(line, key) == Some(value)
}

pub(crate) fn field_u32(line: &str, key: &str) -> Option<u32> {
    field(line, key)?.parse().ok()
}

/// `txid=` on `line`, if it is 64 hex digits.
fn txid_field(line: &str) -> Option<String> {
    let txid = field(line, "txid")?;
    (txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit())).then(|| txid.to_string())
}

/// Strip ANSI CSI sequences. The mint colours its log when the environment
/// asks for it (e.g. `COLORTERM`), and the escapes split `key=value` fields.
pub(crate) fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
