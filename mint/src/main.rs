//! The Zcash Name Service attested Mint.
//!
//! Boot establishes identity, syncs from the wallet origin checkpoint to the
//! chain tip, and verifies genesis (ceremony anchors adopted, minimum Treasury balance).
//! `main` is then a pure run loop: it follows Zebra's canonical chain,
//! scans each new block, enforces the Registry transition law, services
//! Treasury memos (paid claims, update and release requests, OTP responses,
//! buy requests), runs the lifecycle (expiry releases), and
//! sweeps the Treasury. The mint authors no genesis state: the anchor
//! pool is created once by the keygen ceremony and replenishes itself
//! through every claim.

use futures_util::{stream, StreamExt};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use zcash_client_backend::data_api::wallet::TargetHeight;
use zcash_client_backend::data_api::WalletRead as _;
use zcash_protocol::consensus::BranchId;
use zcash_protocol::value::Zatoshis;
use zns_mint::boot::Boot;
use zns_mint::mint::mtp::MtpTracker;
use zns_mint::mint::note::assemble;
use zns_mint::mint::{
    note, relay, Action, MintInbound, Request, Term, UnifiedAddress, REGISTRY_ACCOUNT,
    TREASURY_ACCOUNT,
};
use zns_mint::registry::listing::{listable, BuyRefusal, ListRefusal};
use zns_mint::registry::protection;
use zns_mint::treasury::pricing::{fetch_round, Oracle};
use zns_mint::treasury::{self, Market, MarketRefusal, OtpCode, OtpQueue};
use zns_mint::wallet::CONFIRMATIONS;
use zns_mint::zcash::{MempoolChangeKind, MempoolSession, TipSession, TransportError};
use zns_mint::{metrics, mint, NETWORK};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let Boot {
        chain,
        source,
        mut wallet,
        treasury_keys,
        registry_keys,
        sapling_spend,
        sapling_output,
        mut mtp,
        oracle,
        mut challenges,
        access_code_key,
        protected_names,
        https_client,
        mut registry,
        mut name_notes,
        mut requests,
        mut refunds,
        mut market,
        treasury_address,
        registry_ufvk,
        seed_fingerprint,
        capsule_hash,
        #[cfg(not(feature = "non-tee"))]
        guest,
    } = Boot::start().await;

    metrics::install();
    metrics::identity(&treasury_address, &registry_ufvk);
    metrics::ceremony(&seed_fingerprint, &capsule_hash);
    #[cfg(not(feature = "non-tee"))]
    metrics::guest(&guest.measurement, &guest.guest_policy);
    tracing::info!(
        height = u32::from(wallet.tip().block_height()),
        hash = %wallet.tip().block_hash(),
        "mint awaiting Zebra tips"
    );

    let mut connection = TipSession::open(chain.clone())
        .await
        .unwrap_or_else(|error| panic!("FATAL: Zebra refused the tip stream: {error}"));
    let mempool = MempoolSession::open(chain)
        .await
        .unwrap_or_else(|error| panic!("FATAL: Zebra refused the mempool stream: {error}"));
    // A tip that wins the select drops `next()`; the stream keeps a
    // half-done repair alive across that drop.
    let mut mempool = std::pin::pin!(stream::unfold(mempool, |mut session| async move {
        let change = session.next().await;
        Some((change, session))
    }));
    // Each HTTPS read updates its own value when it comes back. The run
    // loop reads the latest and never waits for one.
    let (oracle_tx, oracle) = watch::channel(oracle);
    let (table_tx, protected_names) = watch::channel(protected_names);
    'run: loop {
        // Every pass ends here, however it ended: the names the queues
        // still hold are in flight until the next tip.
        metrics::requests_in_flight(
            requests
                .names()
                .chain(
                    challenges
                        .iter()
                        .filter(|challenge| !challenge.is_relayed())
                        .map(|challenge| challenge.request.name()),
                )
                .chain(market.names())
                .chain(name_notes.authorized_names()),
            challenges
                .iter()
                .filter(|challenge| challenge.is_relayed())
                .map(|challenge| challenge.request.name()),
        );
        // The tip read stays pinned across mempool events. A reconnect
        // pause runs to the end.
        let mut tip_wait = std::pin::pin!(connection.next_tip(&source));
        let best_height = loop {
            tokio::select! {
                biased;
                tip = &mut tip_wait => {
                    break tip
                        .unwrap_or_else(|error| {
                            panic!("FATAL: Zebra could not answer its tip: {error}")
                        })
                        .0;
                }
                event = mempool.next() => {
                let (kind, txid) = match event {
                    Some(Ok(change)) => change,
                    Some(Err(error)) => panic!("FATAL: Zebra refused the mempool stream: {error}"),
                    None => unreachable!("the mempool stream never ends"),
                };
                // A request seen in the mempool opens its challenge and
                // relays it now. A transparent spend can chain on unmined
                // transactions, so it waits for its block. One request
                // per transaction, so one conflicting spend voids one code.
                // A name with a live challenge waits for its block too: a
                // killed request costs one relay per name per `D_OTP`.
                if kind != MempoolChangeKind::Added {
                    continue;
                }
                let tip = wallet.tip().block_height();
                let tx = match source
                    .get_raw_transaction(BranchId::for_height(&NETWORK, tip), txid)
                    .await
                {
                    Ok(Some(tx)) => tx,
                    Ok(None) => continue,
                    Err(error) => {
                        tracing::warn!(%error, %txid, "mempool transaction not fetched");
                        continue;
                    }
                };
                if tx
                    .transparent_bundle()
                    .is_some_and(|bundle| !bundle.vin.is_empty())
                {
                    continue;
                }
                let mtp_now = mtp
                    .next()
                    .expect("FATAL: MTP unavailable before a mempool relay");
                let target_height = tip + 1;
                let candidate = note::decrypt_treasury_transaction(
                    &tx,
                    tip,
                    &treasury_keys,
                )
                .into_iter()
                .filter_map(|(paid, memo)| match MintInbound::decode(&NETWORK, &memo) {
                    MintInbound::Request(
                        request @ (Request::Update { .. } | Request::Release { .. }),
                    ) => Some((request, paid)),
                    _ => None,
                })
                .find_map(|(request, paid)| {
                    let name = request.name();
                    if challenges.holds_name(name)
                        || !market.allows_transition(name)
                        || name_notes.note_pending(name)
                        || paid < treasury::CHALLENGE_FEE
                    {
                        return None;
                    }
                    let record = registry.record(name)?;
                    let ua = record.ua().clone();
                    record
                        .allows_challenge(&request, target_height, mtp_now)
                        .then_some((request, ua))
                });
                let Some((request, ua)) = candidate else {
                    continue;
                };
                let challenge = challenges.open(request, txid, ua.clone(), mtp_now);
                if relay(
                    &mut wallet,
                    &treasury_keys,
                    &sapling_spend,
                    &sapling_output,
                    &source,
                    &ua,
                    challenge.encode(&NETWORK),
                    challenge.request.name(),
                    challenge.request.action(),
                )
                .await
                {
                    challenges.relayed(&challenge.request, &ua);
                }
            }
            }
        };
        // The HTTPS reads start at the tip and run beside the pass.
        tokio::spawn({
            let client = https_client.clone();
            let oracle_tx = oracle_tx.clone();
            async move {
                let round = fetch_round(&client).await;
                oracle_tx.send_modify(|oracle| oracle.record(round));
            }
        });
        tokio::spawn({
            let client = https_client.clone();
            let table_tx = table_tx.clone();
            async move {
                match protection::fetch(&client).await {
                    Ok(fresh) => {
                        table_tx.send_replace(fresh);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "protected-names read failed; the last table stands")
                    }
                }
            }
        });

        // The fork point is the highest block the wallet shares with Zebra's
        // best chain, read from fetched blocks alone. A fetched block the
        // wallet already holds is the fork point. A fetched block whose
        // parent the wallet holds sits one above it and is the first to
        // connect. After a reorg neither holds, and the walk steps down. No
        // state above the fork point survives.
        let mut height = (wallet.tip().block_height() + 1).min(best_height);
        let (ancestor, mut connecting) = loop {
            let below = height - 1;
            let held = wallet.block_hash_at(height);
            let held_below = wallet.block_hash_at(below);
            if held.is_none() && held_below.is_none() {
                panic!(
                    "FATAL: no common ancestor within the wallet's applied chain \
                     (data exhausted at height {})",
                    u32::from(height)
                );
            }
            let block = match source.canonical_block(height).await {
                Ok(block) => block,
                Err(TransportError::NotOnBestChain) => {
                    tracing::warn!(
                        height = u32::from(height),
                        "the chain moved under the fork-point walk; re-converging"
                    );
                    continue 'run;
                }
                Err(error) => {
                    panic!("FATAL: Zebra returned an invalid canonical block: {error}")
                }
            };
            if held == Some(block.header().hash()) {
                break (height, None);
            }
            if held_below == Some(block.header().prev_block) {
                break (below, Some(block));
            }
            height = below;
        };

        if ancestor < wallet.tip().block_height() {
            // The wallet commits first. A refusal leaves the other faculties
            // where they were. They then follow the height that committed,
            // which can be the boot origin below the requested ancestor.
            let rewound = wallet
                .truncate_to(ancestor)
                .expect("FATAL: wallet could not rewind to the common ancestor")
                .block_height();
            registry.truncate_to_height(rewound);

            // Rebuild the entire MTP window at the committed height. Retaining a
            // partial old window and appending the same heights again would
            // mix histories after a deep reorg.
            mtp = MtpTracker::default();
            mtp.backfill(rewound, |height| {
                let source = source.clone();
                async move { source.header_time(height).await }
            })
            .await
            .expect("FATAL: MTP reconstruction after reorg failed");
            challenges = OtpQueue::default();
            market = Market::new();
            name_notes.rewind_to(rewound);
            name_notes.mark_seen(&registry);
            name_notes.drop_predecessor_spent(&registry);
            requests.truncate_to(rewound);
            refunds.truncate_to(rewound);
            tracing::warn!(
                height = u32::from(rewound),
                hash = %wallet.tip().block_hash(),
                "mint rewound to canonical ancestor"
            );
        }

        // MTP still names the previous tip's day. Catch-up may cross a
        // midnight; `today` after apply is the same local the oracle
        // gets, and the sweep sees the diff.
        let previous_day = mtp
            .current_day()
            .expect("FATAL: MTP unavailable before catch-up");

        // Connect every missing canonical block in strict order: the block
        // found above the fork point first, then each next one fetched with
        // retry. `apply_block` is the one body shared with boot.
        // Requests whose code was spent while their block was applied.
        // The request pass must not open a second code for them.
        let mut answered: Vec<Request> = Vec::new();
        while wallet.tip().block_height() < best_height {
            let next_height = wallet.tip().block_height() + 1;
            let block = match connecting.take() {
                Some(block) => block,
                None => match source.canonical_block(next_height).await {
                    Ok(block) => block,
                    Err(TransportError::NotOnBestChain) => {
                        tracing::warn!(
                            height = u32::from(next_height),
                            "the chain moved under the block fetch; re-converging"
                        );
                        continue 'run;
                    }
                    Err(error) => {
                        panic!("FATAL: Zebra returned an invalid canonical block: {error}")
                    }
                },
            };
            // The chain may move under the fetches; a non-extending block
            // discards the cycle — the reorg's own queued tip notification
            // wakes the fork-point walk.
            if block.header().prev_block != wallet.tip().block_hash() {
                tracing::warn!(
                    height = u32::from(next_height),
                    "fetched block does not extend the applied chain; re-converging"
                );
                continue 'run;
            }
            let payments = treasury::transparent_payments(&block);
            // `block_mtp` is the block's own clock: a challenge expired
            // by it completes nothing in it, and the law reads it.
            let (arrivals, block_mtp) = mint::apply_block(
                &registry_keys,
                &treasury_keys,
                block,
                next_height,
                &mut wallet,
                &mut registry,
                &mut mtp,
            );
            name_notes.mark_seen(&registry);
            name_notes.drop_predecessor_spent(&registry);
            // A relayed challenge whose request never mined paid for a
            // relay that nothing paid back: a dead relay.
            let dead_relays = challenges
                .expire(block_mtp)
                .into_iter()
                .filter(|challenge| {
                    challenge.is_relayed()
                        && !wallet
                            .get_tx_height(challenge.txid())
                            .is_ok_and(|height| height.is_some())
                })
                .count();
            metrics::dead_relays(dead_relays);
            // A mined repeat takes the code before this block's replies
            // are read. The fee and the authorization are the same ones
            // the request pass requires.
            let trigger = next_height + 1;
            // A challenge is relayed in the trigger block, so it is judged
            // at that block's MTP, as the mempool path and the relay judge
            // it.
            let trigger_mtp = mtp
                .next()
                .expect("FATAL: MTP unavailable at the applied block");
            for (txid, inbound, paid) in &arrivals {
                let MintInbound::Request(
                    request @ (Request::Update { .. } | Request::Release { .. }),
                ) = inbound
                else {
                    continue;
                };
                let name = request.name();
                if !market.allows_transition(name)
                    || name_notes.note_pending(name)
                    || !registry.record(name).is_some_and(|record| {
                        record.allows_challenge(request, trigger, trigger_mtp)
                    })
                    || *paid < treasury::CHALLENGE_FEE
                {
                    continue;
                }
                challenges.paid_by(request, *txid);
            }
            market.expire(block_mtp);
            market.reconcile(&registry);
            for (txid, inbound, paid) in arrivals {
                match inbound {
                    // A list challenge. Its code authorizes the list note
                    // that starts the listing.
                    MintInbound::Request(Request::List(listing)) => {
                        let name = &listing.name;
                        let Some(record) = registry.record(name) else {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "list fee kept: name is not live"
                            );
                            continue;
                        };
                        let refused = if paid < treasury::CHALLENGE_FEE
                            || record.is_release_due(trigger_mtp)
                            || name_notes.note_pending(name)
                        {
                            Some("list fee kept: listing not opened")
                        } else {
                            match listable(&listing.ask, next_height) {
                                Err(ListRefusal::BadTerms) => {
                                    Some("list fee kept: bad auction terms")
                                }
                                Err(ListRefusal::Ended) => {
                                    Some("list fee kept: the auction has ended")
                                }
                                Ok(()) if listing.ua != *record.ua() => {
                                    Some("list fee kept: lister is not the owner")
                                }
                                Ok(()) if !market.allows_transition(name) => {
                                    Some("list fee kept: a buy is open")
                                }
                                Ok(()) => None,
                            }
                        };
                        if let Some(reason) = refused {
                            tracing::info!(%txid, name = %name.as_str(), "{reason}");
                            continue;
                        }
                        let request = Request::List(listing);
                        challenges.paid_by(&request, txid);
                        challenges.open(request, txid, record.ua().clone(), trigger_mtp);
                    }
                    // A delist challenge. Its code authorizes the delist note
                    // that ends the listing.
                    MintInbound::Request(Request::Delist { name, ua }) => {
                        let refused = if paid < treasury::CHALLENGE_FEE
                            || name_notes.note_pending(&name)
                            || registry
                                .record(&name)
                                .is_none_or(|record| *record.ua() != ua)
                        {
                            Some("delist fee kept: listing unchanged")
                        } else if !market.allows_transition(&name) {
                            Some("delist fee kept: a buy is open")
                        } else if registry.listing(&name).is_none() {
                            Some("delist fee kept: listing unchanged")
                        } else {
                            None
                        };
                        if let Some(reason) = refused {
                            tracing::info!(%txid, name = %name.as_str(), "{reason}");
                            continue;
                        }
                        let controller = ua.clone();
                        let request = Request::Delist { name, ua };
                        challenges.paid_by(&request, txid);
                        challenges.open(request, txid, controller, trigger_mtp);
                    }
                    // A buy that opens removes the name's challenges. An
                    // intent that did not win an auction goes back.
                    MintInbound::Request(Request::Buy { name, ua: bob }) => {
                        if registry.record(&name).is_none() {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                "buy fee kept: name is not live"
                            );
                            continue;
                        }
                        if paid < treasury::CHALLENGE_FEE {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                "buy fee kept: sale not opened"
                            );
                            continue;
                        }
                        // A buy already on the name refuses first.
                        let opened = match market.allows_buy(&name) {
                            Err(refusal) => Err(refusal),
                            Ok(()) => {
                                let terms =
                                    match registry.authorize_buy(&name, next_height, trigger_mtp) {
                                        Ok(terms) if !name_notes.note_pending(&name) => terms,
                                        Err(BuyRefusal::Early { start }) => {
                                            tracing::info!(
                                                %txid,
                                                name = %name.as_str(),
                                                "buy returned: the auction has not started"
                                            );
                                            refunds.admit_with_note(
                                                txid,
                                                &bob,
                                                &name,
                                                next_height,
                                                paid,
                                                Some(format!(
                                                    "ZNS:wait:{}:{}",
                                                    name.as_str(),
                                                    u32::from(start)
                                                )),
                                            );
                                            continue;
                                        }
                                        Err(BuyRefusal::NotListed) => {
                                            tracing::info!(
                                                %txid,
                                                name = %name.as_str(),
                                                "buy fee kept: name is not listed"
                                            );
                                            continue;
                                        }
                                        Ok(_) | Err(BuyRefusal::ReleaseDue) => {
                                            tracing::info!(
                                                %txid,
                                                name = %name.as_str(),
                                                paid = paid.into_u64(),
                                                "buy fee kept: sale not opened"
                                            );
                                            continue;
                                        }
                                    };
                                market.open_buy(
                                    &name,
                                    &bob,
                                    terms,
                                    OtpCode::generate(),
                                    trigger_mtp,
                                )
                            }
                        };
                        match opened {
                            Ok(_) => challenges.remove(&name),
                            Err(MarketRefusal::Held { until }) => {
                                tracing::info!(
                                    %txid,
                                    name = %name.as_str(),
                                    "buy returned: the name is held"
                                );
                                refunds.admit_with_note(
                                    txid,
                                    &bob,
                                    &name,
                                    next_height,
                                    paid,
                                    Some(format!(
                                        "ZNS:held:{}:{}",
                                        name.as_str(),
                                        until.as_seconds()
                                    )),
                                );
                            }
                            Err(MarketRefusal::AlreadyOpen) => tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "buy fee kept: sale already open"
                            ),
                            Err(MarketRefusal::PaymentTaken) => tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "buy fee kept: that payment is already open"
                            ),
                        }
                    }
                    MintInbound::Request(
                        request @ (Request::Claim { .. }
                        | Request::Update { .. }
                        | Request::Release { .. }),
                    ) => {
                        requests.record(txid, request, paid, next_height);
                    }
                    // The right code spends its OTP, and the transition it
                    // authorizes is ruled on at the block that carried it.
                    // A refused response is refunded, less the refund fee.
                    // Until its code is known to be right, anyone could have
                    // sent it, so it goes back to the memo address. Once the
                    // code is right, the controller it was relayed to paid,
                    // and it goes back to that controller.
                    MintInbound::Response { name, ua, memo } => {
                        let mut refund = |to: &UnifiedAddress, amount| {
                            refunds.admit(txid, to, &name, next_height, amount)
                        };
                        // A buy holds the name. A code already issued cannot
                        // apply an update, release, list, or delist, and its
                        // payment returns.
                        if !market.allows_transition(&name) {
                            challenges.remove(&name);
                            refund(&ua, paid);
                            continue;
                        }
                        // The controller of a relayed challenge this code
                        // answers, whatever terms the response repeats.
                        let backing = challenges
                            .answered_by(&NETWORK, &memo)
                            .map(|challenge| (challenge.txid(), challenge.controller().clone()));
                        // The code stays until the wallet holds its request.
                        // An earlier reply is refunded.
                        if let Some((request_txid, controller)) = &backing {
                            if !wallet
                                .get_tx_height(*request_txid)
                                .is_ok_and(|height| height.is_some())
                            {
                                refund(controller, paid);
                                continue;
                            }
                        }
                        let Some(sent) = challenges.answer(&NETWORK, &memo) else {
                            // A wrong code, or no live challenge, goes back to
                            // the memo address; the right code with other
                            // terms, to its controller.
                            let to = backing.as_ref().map_or(&ua, |(_, controller)| controller);
                            refund(to, paid);
                            continue;
                        };
                        let name = sent.request.name();
                        let controller = sent.controller();
                        // A new term keeps the whole payment once it covers
                        // the price; otherwise, all of it goes back.
                        let rest = match &sent.request {
                            Request::Update { term, .. } if *term != Term::Existing => oracle
                                .borrow()
                                .quote(name, *term)
                                .filter(|price| paid >= *price)
                                .map(|_| Zatoshis::ZERO),
                            _ => Some(paid),
                        };
                        let Some(rest) = rest else {
                            refund(controller, paid);
                            continue;
                        };
                        let authorized = match &sent.request {
                            Request::Update { name, ua, term } => {
                                registry.authorize_update(name, ua, *term, block_mtp)
                            }
                            Request::Release { name, ua } => registry.authorize_release(name, ua),
                            Request::List(listing) => {
                                registry.authorize_list(listing, block_mtp, next_height)
                            }
                            Request::Delist { name, ua } => {
                                registry.authorize_delist(name, ua, block_mtp)
                            }
                            Request::Claim { .. } | Request::Buy { .. } => continue,
                        };
                        let Some(note) = authorized else {
                            tracing::debug!(
                                %txid,
                                name = %name.as_str(),
                                queued = name_notes.note_pending(name),
                                "transition refused; OTP spent"
                            );
                            refund(controller, paid);
                            continue;
                        };
                        if !name_notes.admit(next_height, note) {
                            tracing::debug!(
                                %txid,
                                name = %name.as_str(),
                                queued = true,
                                "transition refused; OTP spent"
                            );
                            refund(controller, paid);
                            continue;
                        }
                        // The only durable record that a release was voluntary.
                        if sent.request.action().is_release() {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "voluntary release authorized"
                            );
                        }
                        challenges.remove(name);
                        answered.push(sent.request.clone());
                        if rest > Zatoshis::ZERO {
                            refund(controller, rest);
                        }
                    }
                    MintInbound::Unrecognized => {
                        tracing::info!(
                            txid = %txid,
                            value_zec = paid.into_u64() as f64 / 1e8,
                            height = u32::from(next_height),
                            "treasury received non-request payment"
                        );
                    }
                }
            }
            market.observe(
                |name| registry.record(name).map(|record| record.ua().clone()),
                &payments,
                block_mtp,
                next_height,
            );
        }

        tracing::info!(
            height = u32::from(wallet.tip().block_height()),
            "scanned to tip"
        );
        let tip = wallet.tip().block_height();
        let tip_hash = wallet.tip().block_hash();
        let target_height = tip + 1;
        let mtp_now = mtp
            .next()
            .expect("FATAL: MTP unavailable at the applied tip");

        let today = mtp
            .current_day()
            .expect("FATAL: MTP unavailable at the applied tip");
        // The rate the oracle holds now: the round this tip started is not
        // in it yet, and does not reprice the requests below.
        let rate = oracle.borrow().current();
        let exact_tip = source
            .canonical_tip()
            .await
            .unwrap_or_else(|error| panic!("FATAL: Zebra could not answer its tip: {error}"));
        if exact_tip != (tip, tip_hash) {
            tracing::warn!(
                scanned_height = u32::from(tip),
                scanned_hash = %tip_hash,
                zebra_height = u32::from(exact_tip.0),
                zebra_hash = %exact_tip.1,
                "tip moved since the scan; skipping rules until next notification"
            );
            continue;
        }
        // The three gauges: chain level, money level, price level.
        let treasury_zats = wallet
            .get_wallet_summary(CONFIRMATIONS)
            .expect("FATAL: balance summary failed")
            .expect("FATAL: chain knowledge missing before gauge")
            .account_balances()
            .get(&TREASURY_ACCOUNT)
            .expect("FATAL: treasury account missing from summary")
            .total()
            .into_u64();
        metrics::snapshot(tip, treasury_zats, oracle.borrow().current().into_u64());

        // Each request is decided once, in queue order.
        for (txid, request, paid, note_height) in requests.pending() {
            requests.resolved(txid);
            match &request {
                Request::Claim {
                    name,
                    ua,
                    term,
                    code,
                } => {
                    // A protected name claims only with its code. No code
                    // is no guess, and the payment is refunded.
                    let protected = protected_names.borrow().is_protected(name, mtp_now);
                    if protected && code.is_none() {
                        refunds.admit(txid, ua, name, note_height, paid);
                        continue;
                    }
                    // The quote at first sight is binding. A quote above
                    // the money supply is dead; the payment is kept.
                    let Some(price) = Oracle::quote_at(rate, name, *term) else {
                        tracing::info!(
                            %txid,
                            name = %name.as_str(),
                            paid = paid.into_u64(),
                            "quote above the money supply; payment kept"
                        );
                        continue;
                    };
                    // Below the price, or for a name registered or queued
                    // for an earlier payment, the code is not read, so the
                    // refund says nothing about it.
                    if paid < price || !registry.is_available(name) || name_notes.note_pending(name)
                    {
                        refunds.admit(txid, ua, name, note_height, paid);
                        continue;
                    }
                    // A wrong code keeps the payment: a guess costs the price.
                    if protected && !access_code_key.accepts(name, code.as_ref()) {
                        tracing::info!(
                            %txid,
                            name = %name.as_str(),
                            paid = paid.into_u64(),
                            ua = %ua.encode(&NETWORK),
                            "access code refused; payment kept"
                        );
                        continue;
                    }
                    let Some(claim_note) =
                        registry.authorize_claim(name.clone(), ua.clone(), *term, mtp_now)
                    else {
                        tracing::info!(
                            %txid,
                            name = %name.as_str(),
                            paid = paid.into_u64(),
                            "claim not authorized; payment kept"
                        );
                        continue;
                    };
                    // The earliest payment owns the name until its claim is observed.
                    if name_notes.admit(note_height, claim_note) {
                        challenges.remove(name);
                    } else {
                        refunds.admit(txid, ua, name, note_height, paid);
                    }
                }
                Request::Update { .. } | Request::Release { .. } => {
                    if answered.iter().any(|done| done == &request) {
                        continue;
                    }
                    if !market.allows_transition(request.name()) {
                        tracing::info!(
                            %txid,
                            name = %request.name().as_str(),
                            "challenge kept: a buy is open"
                        );
                        continue;
                    }
                    let name = request.name();
                    let Some(record) = registry.record(name).filter(|record| {
                        !name_notes.note_pending(name)
                            && record.allows_challenge(&request, target_height, mtp_now)
                    }) else {
                        tracing::info!(
                            %txid,
                            name = %request.name().as_str(),
                            paid = paid.into_u64(),
                            "challenge not authorized"
                        );
                        continue;
                    };
                    if paid < treasury::CHALLENGE_FEE {
                        tracing::info!(
                            %txid,
                            name = %request.name().as_str(),
                            paid = paid.into_u64(),
                            "below the challenge fee"
                        );
                        continue;
                    }
                    challenges.paid_by(&request, txid);
                    challenges.open(request.clone(), txid, record.ua().clone(), mtp_now);
                }
                // Decided at their block; they are never recorded.
                Request::List(_) | Request::Delist { .. } | Request::Buy { .. } => {}
            }
        }

        // Queue admission is independent from submission. Retry every
        // requested challenge once during each tip pass.
        for challenge in challenges.unsent() {
            let name = challenge.request.name();
            if !market.allows_transition(name) || name_notes.note_pending(name) {
                continue;
            }
            let Some(record) = registry.record(name).filter(|record| {
                record.allows_challenge(&challenge.request, target_height, mtp_now)
            }) else {
                continue;
            };
            if relay(
                &mut wallet,
                &treasury_keys,
                &sapling_spend,
                &sapling_output,
                &source,
                record.ua(),
                challenge.encode(&NETWORK),
                challenge.request.name(),
                challenge.request.action(),
            )
            .await
            {
                challenges.relayed(&challenge.request, record.ua());
            }
        }

        for otp in market.unrelayed() {
            if relay(
                &mut wallet,
                &treasury_keys,
                &sapling_spend,
                &sapling_output,
                &source,
                &otp.ua,
                otp.encode(&NETWORK),
                &otp.name,
                Action::Sale,
            )
            .await
            {
                market.relayed(&otp.name);
            }
        }

        // A paid sale binds the buyer while the holder is unchanged, on a
        // tip after the payment's block, before the lifecycle admits its
        // own release of the same name.
        for note in market.poll(&registry, tip) {
            let name = note.name().clone();
            if name_notes.admit(tip, note) {
                challenges.remove(&name);
            }
        }

        // A broadcast order is signed again once the tip reaches its expiry height.
        // An order approved in time is kept past the name's deadline until
        // it lands; the release below waits for it.
        name_notes.expire_sent(tip);

        // Lifecycle releases, §4.5.2: the registry owns the term clock
        // and its plural; each tip admits the release notes.
        // `releases_due` re-derives the same notes per tip, so
        // admission is idempotent.
        for (name, release_note) in registry.releases_due(mtp_now) {
            // A buy holds the name past a deadline that falls while it is open.
            if name_notes.note_pending(&name) || !market.allows_transition(&name) {
                continue;
            }
            tracing::info!(name = %name.as_str(), "lifecycle release authorized");
            if name_notes.admit(tip, release_note) {
                challenges.remove(&name);
            }
        }

        for note in name_notes.authorized_notes() {
            // Authority: a claim spends the first pool anchor the wallet
            // can still spend. A pending spend stays out until it is
            // mined or expires. Every other Name Note spends the
            // predecessor — the record's nullifier matched by commitment.
            let authority_nf = if note.action().is_claim() {
                // The name must still be absent from the applied-tip registry.
                if !registry.is_available(note.name()) {
                    tracing::debug!(
                        name = %note.name().as_str(),
                        "claim order dropped: the name is live on the chain"
                    );
                    name_notes.drop_note(note.name());
                    continue;
                }
                match registry.spendable_claim_anchor(|nf| {
                    wallet
                        .unspent_ironwood_note_by_nullifier(
                            REGISTRY_ACCOUNT,
                            nf,
                            TargetHeight::from(target_height),
                        )
                        .is_some()
                }) {
                    Some(nf) => nf,
                    None => {
                        tracing::warn!(
                            name = %note.name().as_str(),
                            anchors = registry.anchor_pool().len(),
                            "no spendable claim anchor"
                        );
                        continue;
                    }
                }
            } else {
                match registry
                    .record(note.name())
                    .and_then(|record| record.nullifier(&note))
                {
                    Some(nf) => nf,
                    None => {
                        tracing::debug!(
                            name = %note.name().as_str(),
                            action = note.action().as_str(),
                            "order dropped: its predecessor is no longer current"
                        );
                        name_notes.drop_note(note.name());
                        continue;
                    }
                }
            };
            let (transaction, fee) = match assemble::prepare(
                &mut wallet,
                &treasury_keys,
                &registry_keys,
                &sapling_spend,
                &sapling_output,
                note.clone(),
                authority_nf,
                tip,
                target_height,
            ) {
                Ok(transaction) => transaction,
                Err(assemble::PrepareError::FeeUnfunded) => {
                    tracing::debug!(
                        name = %note.name().as_str(),
                        action = note.action().as_str(),
                        "NameNote order awaits Treasury fee funds"
                    );
                    continue;
                }
                Err(assemble::PrepareError::AuthorityUnavailable) => {
                    tracing::debug!(
                        name = %note.name().as_str(),
                        action = note.action().as_str(),
                        "NameNote order awaits its authority note"
                    );
                    continue;
                }
                Err(error) => {
                    tracing::error!(
                        %error,
                        name = %note.name().as_str(),
                        action = note.action().as_str(),
                        "NameNote order could not be built"
                    );
                    continue;
                }
            };

            if source.submit(&transaction, "NameNote").await {
                assemble::record_sent(&mut wallet, &transaction, target_height, fee);
                name_notes.mark_sent(note.name(), transaction.expiry_height());
                tracing::info!(
                    txid = %transaction.txid(),
                    name = %note.name().as_str(),
                    action = note.action().as_str(),
                    "NameNote order sent"
                );
            } else {
                tracing::error!(
                    txid = %transaction.txid(),
                    name = %note.name().as_str(),
                    action = note.action().as_str(),
                    "NameNote submission rejected — order will retry"
                );
            }
        }

        // A refund is built on the pass after its payment's block, like a
        // Name Note, one transaction each. The wallet owns it from there,
        // like a sweep. One the Treasury cannot fund yet, or the node
        // refused, stays due.
        for refund in refunds.due(tip) {
            match treasury::issue_refund(
                &mut wallet,
                &treasury_keys,
                &sapling_spend,
                &sapling_output,
                &refund,
            ) {
                Ok(Some(tx)) => {
                    if source.submit(&tx, "refund").await {
                        refunds.paid(&refund);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        %error,
                        payment = %refund.payment(),
                        name = %refund.name().as_str(),
                        "refund not built"
                    );
                }
            }
        }

        // A new MTP day sweeps the Treasury to the vault once. While a
        // refund is queued, its money stays and the sweep waits a day.
        if today > previous_day && refunds.is_empty() {
            match treasury::sweep_to_vault(
                &mut wallet,
                &treasury_keys,
                &sapling_spend,
                &sapling_output,
            ) {
                Ok(Some(tx)) => {
                    source.submit(&tx, "vault sweep").await;
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%error, "vault sweep not built");
                }
            }
        }

        tracing::debug!(
            height = u32::from(tip),
            hash = %tip_hash,
            "mint rules applied at canonical tip"
        );
    }
}
