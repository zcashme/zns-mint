pub(crate) fn tail(log: &str, mark: usize) -> &str {
    log.get(mark..).unwrap_or("")
}

pub(crate) fn fatal(log: &str) -> bool {
    log.lines().any(|line| strip_ansi(line).contains("FATAL"))
}

const REFUSALS: &[&str] = &[
    "payment kept",
    "payment refund",
    "challenge not authorized",
    "challenge kept",
    "below the challenge fee",
    "non-request payment",
];

pub(crate) fn refused(log: &str, txid: &str) -> Option<String> {
    line_for(log, txid, REFUSALS)
}

pub(crate) fn non_request(log: &str, txid: &str) -> Option<String> {
    line_for(log, txid, &["non-request payment"])
}

pub(crate) fn refund(log: &str, txid: &str) -> Option<String> {
    line_for(log, txid, &["payment refund"])
}

fn line_for(log: &str, txid: &str, messages: &[&str]) -> Option<String> {
    log.lines().map(strip_ansi).find(|line| {
        field_is(line, "txid", txid) && messages.iter().any(|message| line.contains(message))
    })
}

pub(crate) fn name_notes_sent(log: &str, name: &str, action: &str) -> Vec<String> {
    txids(log, "NameNote order sent", name, action)
}

pub(crate) fn challenge_relayed(log: &str, name: &str, action: &str) -> Option<String> {
    txids(log, "OTP sent", name, action).pop()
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

fn txid_field(line: &str) -> Option<String> {
    let txid = field(line, "txid")?;
    (txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit())).then(|| txid.to_string())
}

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
