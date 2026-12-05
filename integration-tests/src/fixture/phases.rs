//! The three user verbs against the live mint: claim, update, release.
//!
//! Update and release are gated by an on-chain OTP challenge the mint
//! relays to the controller on record; the wallet reads its own challenge
//! note and echoes the code. `D_OTP` is 1800 s of chain time, so echoes
//! are paid promptly after the challenge is read.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::json;

use super::log::{self, challenge_relayed, name_notes_sent, tail};
use super::stack::Stack;
use super::verify::{registry_commitment_keys, wait_for_verified_name_note, VerifiedNameNote};

const SETTLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Pay `ZNS:claim:forever:<name>:<ua>`, wait for the mint, and verify the
/// Name Note on chain. `name` must not be protected (no `zn_names` row), so
/// the claim needs no access code.
///
/// Fails early if the mint logs that it refused the payment. The note
/// must decrypt and match its `cmx` under `zns-verify`, carry `claim`, the
/// user's UA, expiry `none`, value 0 and the non-tee Registry keys, and be
/// one of the orders the mint logged as sent.
pub async fn claim(stack: &mut Stack, name: &str) -> Result<VerifiedNameNote> {
    let mark = stack.mint.log_text().len();
    let memo = format!("ZNS:claim:forever:{name}:{}", stack.user.ua);
    let pay_txid = stack.user.pay_treasury(&memo).await?;
    eprintln!("claim payment txid {pay_txid}");
    // Confirm the payment, then leave the tip still so mint's
    // `exact_tip == cursor` gate can run intake (a racing tip skips it).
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

/// Pay the request that moves `prev`'s name to `to`, answer the challenge the
/// mint relays to the current controller, verify the successor note binds
/// `to`. The term slot is `none` — carried forward — because a forever
/// record rejects a term-carrying update.
pub async fn update(
    stack: &mut Stack,
    prev: &VerifiedNameNote,
    to: &str,
) -> Result<VerifiedNameNote> {
    transition(stack, "update", Some("none"), prev, to).await
}

/// Pay the release request, answer the controller challenge, verify the
/// release note that terminates the chain.
pub async fn release(stack: &mut Stack, prev: &VerifiedNameNote) -> Result<VerifiedNameNote> {
    let ua = stack.user.ua.clone();
    transition(stack, "release", None, prev, &ua).await
}

/// One non-claim transition by the current controller, `stack.user`:
/// request memo, OTP challenge, OTP response, successor. `ua` is the
/// address the request names; the challenge is read at the controller's
/// own.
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

/// Poll the mint log after `mark` for the submitted Name Note. Returns the
/// verified note once mint submits it and the chain carries it.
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
    // An echo can be refunded or kept and still get its Name Note, so it
    // only fails early on a memo the mint could not read. A rejected
    // submission is not a failure: the mint retries it, and the chain says
    // whether it lands.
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
    // Read after the wait: an order that expired during it was sent again,
    // and the mint logs a send before its transaction can be mined.
    let sent = name_notes_sent(log::tail(&stack.mint.log_text(), mark), name, action);
    if !sent.contains(&note.txid) {
        bail!(
            "on-chain Name Note txid {} is none the mint sent: {sent:?}",
            note.txid
        );
    }
    Ok(Some(note))
}

/// Wait for the mint's `controller challenged` line for `name` and
/// `action` after `mark`; returns the challenge txid. With `poke`, one block
/// is mined if nothing came after 90 s. The happy path does not poke: the
/// mint has to challenge from the block that carries the request.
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

/// Read the OTP code from the challenge note the wallet at `ua` received.
///
/// Mines until the challenge is in a block, then waits for the wallet to
/// show it. A challenge mined just after broadcast can miss the wallet's
/// mempool stream: the scan queues the block and the memo arrives on a
/// later tip, so the chain keeps moving until `z_viewtransaction` answers.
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

/// The six-digit code in a `ZNS:otp:` memo paid to `ua`.
fn otp_from_view(view: &serde_json::Value, ua: &str) -> Option<String> {
    let outputs = view.get("outputs")?.as_array()?;
    for output in outputs {
        if output.get("address").and_then(|a| a.as_str()) != Some(ua) {
            continue;
        }
        let Some(text) = output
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
        else {
            continue;
        };
        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() == 6
            && parts[0] == "ZNS"
            && parts[1] == "otp"
            && parts[2].len() == 6
            && parts[2].bytes().all(|b| b.is_ascii_digit())
        {
            return Some(parts[2].to_string());
        }
    }
    None
}
