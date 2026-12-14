use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::json;

use super::log::{self, challenge_relayed, name_notes_sent, tail};
use super::stack::Stack;
use super::verify::{registry_commitment_keys, wait_for_verified_name_note, VerifiedNameNote};

const SETTLE_TIMEOUT: Duration = Duration::from_secs(600);

pub async fn claim(stack: &mut Stack, name: &str) -> Result<VerifiedNameNote> {
    let mark = stack.mint.log_text().len();
    let memo = format!("ZNS:claim:forever:{name}:{}", stack.user.ua);
    let pay_txid = stack.user.pay_treasury(&memo).await?;
    eprintln!("claim payment txid {pay_txid}");
    stack.zebra.generate_blocks(1).await?;

    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let started = Instant::now();
    let mut poked = false;
    loop {
        let note = poll_submitted_note(stack, mark, name, "claim", &pay_txid).await?;
        if let Some(txid) = note {
            assert_eq!(txid.action, "claim");
            assert_eq!(txid.ua, stack.user.ua);
            assert_eq!(txid.expires_at.as_deref(), Some("none"));
            assert_eq!(txid.prev, "0".repeat(64));
            assert_eq!(txid.value, 0);
            let (g_d, pk_d) = registry_commitment_keys()?;
            assert_eq!(txid.g_d, g_d);
            assert_eq!(txid.pk_d, pk_d);
            let owner = stack.user.ua.clone();
            check_confirmation(stack, &txid, &owner, &pay_txid).await?;
            return Ok(txid);
        }
        if Instant::now() >= deadline {
            bail!(
                "mint did not register {name} within 600s:\n{}",
                stack.mint.exit_detail()
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        if !poked && started.elapsed() > Duration::from_secs(90) {
            stack.zebra.generate_blocks(1).await?;
            poked = true;
        }
    }
}

pub async fn update(
    stack: &mut Stack,
    prev: &VerifiedNameNote,
    to: &str,
) -> Result<VerifiedNameNote> {
    transition(stack, "update", Some("none"), prev, to).await
}

pub async fn release(stack: &mut Stack, prev: &VerifiedNameNote) -> Result<VerifiedNameNote> {
    let ua = stack.user.ua.clone();
    transition(stack, "release", None, prev, &ua).await
}

async fn transition(
    stack: &mut Stack,
    action: &str,
    expires: Option<&str>,
    prev: &VerifiedNameNote,
    ua: &str,
) -> Result<VerifiedNameNote> {
    let controller = stack.user.ua.clone();
    let name = prev.name.as_str();
    let request = match action {
        "update" => format!("ZNS:update:none:{name}:{ua}"),
        "release" => format!("ZNS:release:{name}:{ua}"),
        other => bail!("unknown action {other}"),
    };

    let mark = stack.mint.log_text().len();
    let pay_txid = stack.user.pay_treasury(&request).await?;
    eprintln!("{action} payment txid {pay_txid}");
    stack.zebra.generate_blocks(1).await?;

    let challenge_txid = wait_for_challenge(stack, mark, name, action, &pay_txid, false).await?;
    eprintln!("{action} challenge txid {challenge_txid}");

    let code = read_otp(stack, &challenge_txid, &controller).await?;
    eprintln!("{action} otp read");

    let echo = format!("ZNS:otp:{code}:{name}:{action}:{ua}");
    let echo_mark = stack.mint.log_text().len();
    let echo_txid = stack.user.pay_treasury(&echo).await?;
    eprintln!("{action} echo txid {echo_txid}");
    stack.zebra.generate_blocks(1).await?;

    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let started = Instant::now();
    let mut poked = false;
    loop {
        let note = poll_submitted_note(stack, echo_mark, name, action, &echo_txid).await?;
        if let Some(txid) = note {
            assert_eq!(txid.action, action);
            assert_eq!(txid.ua, ua);
            assert_eq!(txid.expires_at.as_deref(), expires);
            assert_eq!(txid.prev, prev.own_cmx);
            assert_eq!(txid.value, 0);
            let (g_d, pk_d) = registry_commitment_keys()?;
            assert_eq!(txid.g_d, g_d);
            assert_eq!(txid.pk_d, pk_d);
            check_confirmation(stack, &txid, &controller, &echo_txid).await?;
            return Ok(txid);
        }
        if Instant::now() >= deadline {
            bail!(
                "mint did not settle {action} within 600s:\n{}",
                stack.mint.exit_detail()
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        if !poked && started.elapsed() > Duration::from_secs(90) {
            stack.zebra.generate_blocks(1).await?;
            poked = true;
        }
    }
}

async fn poll_submitted_note(
    stack: &mut Stack,
    mark: usize,
    name: &str,
    action: &str,
    pay_txid: &str,
) -> Result<Option<VerifiedNameNote>> {
    if !stack.mint.is_running() {
        bail!(
            "mint died while settling {action}:\n{}",
            stack.mint.exit_detail()
        );
    }
    let log = stack.mint.log_text();
    let tail = tail(&log, mark);
    let refused = if action == "claim" {
        log::refused(tail, pay_txid)
    } else {
        log::non_request(tail, pay_txid)
    };
    if let Some(line) = refused {
        bail!(
            "mint refused the {action} payment {pay_txid} for {name}: {line}\n{}",
            stack.mint.exit_detail()
        );
    }
    if name_notes_sent(tail, name, action).is_empty() {
        return Ok(None);
    }
    let scan_from = stack.zebra.tip_height().await?;
    let note = wait_for_verified_name_note(&stack.zebra, &mut stack.mint, name, scan_from).await?;
    eprintln!(
        "verified Name Note height={} txid={}",
        note.height, note.txid
    );
    let sent = name_notes_sent(log::tail(&stack.mint.log_text(), mark), name, action);
    if !sent.contains(&note.txid) {
        bail!(
            "on-chain Name Note txid {} is none the mint sent: {sent:?}",
            note.txid
        );
    }
    Ok(Some(note))
}

pub(crate) async fn wait_for_challenge(
    stack: &mut Stack,
    mark: usize,
    name: &str,
    action: &str,
    pay_txid: &str,
    poke: bool,
) -> Result<String> {
    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let started = Instant::now();
    let mut poked = false;
    loop {
        if !stack.mint.is_running() {
            bail!(
                "mint died before challenging {action} of {name}:\n{}",
                stack.mint.exit_detail()
            );
        }
        let log = stack.mint.log_text();
        if log::fatal(&log) {
            bail!(
                "mint fatal before challenging {action} of {name}:\n{}",
                stack.mint.exit_detail()
            );
        }
        let tail = tail(&log, mark);
        if let Some(line) = log::refused(tail, pay_txid) {
            bail!(
                "mint refused the {action} request {pay_txid} for {name}: {line}\n{}",
                stack.mint.exit_detail()
            );
        }
        if let Some(txid) = challenge_relayed(tail, name, action) {
            return Ok(txid);
        }
        if Instant::now() >= deadline {
            bail!(
                "mint did not relay a {action} challenge for {name} within {SETTLE_TIMEOUT:?}:\n{}",
                stack.mint.exit_detail()
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        if poke && !poked && started.elapsed() > Duration::from_secs(90) {
            stack.zebra.generate_blocks(1).await?;
            poked = true;
        }
    }
}

pub(crate) async fn read_otp(stack: &mut Stack, challenge_txid: &str, ua: &str) -> Result<String> {
    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let mut from = stack.zebra.tip_height().await?;
    let confirmed = loop {
        if !stack.mint.is_running() {
            bail!(
                "mint died while waiting for the OTP challenge:\n{}",
                stack.mint.exit_detail()
            );
        }
        stack.zebra.generate_blocks(1).await?;
        if let Some(height) = stack.zebra.find_tx_height(challenge_txid, from).await? {
            break height;
        }
        if Instant::now() >= deadline {
            bail!("challenge {challenge_txid} was not mined within {SETTLE_TIMEOUT:?}");
        }
        from = stack.zebra.tip_height().await?.saturating_add(1);
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    let mut synced_to = confirmed;
    let view = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        stack.user.zallet.wait_until_synced(synced_to, left).await?;
        match stack
            .user
            .zallet
            .call("z_viewtransaction", json!([challenge_txid]))
            .await
        {
            Ok(view) => break view,
            Err(error) if Instant::now() < deadline => {
                eprintln!("challenge {challenge_txid} not viewable yet ({error}); mining");
                stack.zebra.generate_blocks(1).await?;
                synced_to += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(error) => return Err(error).context("z_viewtransaction challenge"),
        }
    };
    otp_from_view(&view, ua)
        .with_context(|| format!("no OTP memo for {ua} in challenge {challenge_txid}"))
}

async fn check_confirmation(
    stack: &mut Stack,
    note: &VerifiedNameNote,
    ua: &str,
    payment: &str,
) -> Result<()> {
    let quote = format!("TxID: {payment}");
    let deadline = Instant::now() + SETTLE_TIMEOUT;
    let mut synced_to = note.height;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        stack.user.zallet.wait_until_synced(synced_to, left).await?;
        let view = stack
            .user
            .zallet
            .call("z_viewtransaction", json!([note.txid]))
            .await;
        if let Ok(view) = &view {
            if memos_to(view, ua).iter().any(|memo| memo.contains(&quote)) {
                eprintln!("confirmation for {} quotes {payment}", note.name);
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "Name Note {} carries no confirmation to {ua} quoting {payment}: {view:?}",
                note.txid
            );
        }
        stack.zebra.generate_blocks(1).await?;
        synced_to += 1;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn memos_to(view: &serde_json::Value, ua: &str) -> Vec<String> {
    view.get("outputs")
        .and_then(|outputs| outputs.as_array())
        .into_iter()
        .flatten()
        .filter(|output| output.get("address").and_then(|a| a.as_str()) == Some(ua))
        .filter_map(|output| {
            output
                .get("memoStr")
                .and_then(|m| m.as_str())
                .map(str::to_string)
                .or_else(|| {
                    output
                        .get("memo")
                        .and_then(|m| m.as_str())
                        .and_then(|hex_memo| hex::decode(hex_memo).ok())
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                })
        })
        .collect()
}

fn otp_from_view(view: &serde_json::Value, ua: &str) -> Option<String> {
    memos_to(view, ua).into_iter().find_map(|text| {
        let parts: Vec<&str> = text.split(':').collect();
        (parts.len() == 6
            && parts[0] == "ZNS"
            && parts[1] == "otp"
            && parts[2].len() == 6
            && parts[2].bytes().all(|b| b.is_ascii_digit()))
        .then(|| parts[2].to_string())
    })
}
