use futures_util::StreamExt;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use zcash_address::unified::Encoding as _;
use zcash_client_backend::data_api::wallet::TargetHeight;
use zcash_client_backend::data_api::WalletRead as _;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{target_time_between, BranchId, Parameters as _};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zns_mint::boot::Boot;
use zns_mint::note::assemble::{self, Confirmation};
use zns_mint::note::request::{self, MintInbound, Request};
use zns_mint::note::{Name, NameNote, Term};
use zns_mint::registry::{protection, RequestRefusal};
use zns_mint::treasury::pricing::fetch_round;
use zns_mint::treasury::{
    issue_refund, refund_output, relay, sweep_to_vault, transparent_payments, MarketRefusal,
    OtpCode, OtpQueue, RefundRequest, CHALLENGE_FEE,
};
use zns_mint::wallet::CONFIRMATIONS;
use zns_mint::zcash::mtp::{MtpTracker, MTP_LAG_BLOCKS};
use zns_mint::zcash::TransportError;
use zns_mint::{metrics, sync, NETWORK, REGISTRY_ACCOUNT, TREASURY_ACCOUNT};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let Boot {
        source,
        mut wallet,
        keys,
        sapling_prover,
        mut mtp,
        birthday,
        oracle,
        mut challenges,
        access_code_key,
        protected_names,
        https_client,
        mut registry,
        mut name_notes,
        mut refunds,
        mut market,
        identity,
        ceremony,
        #[cfg(not(feature = "non-tee"))]
        guest,
    } = Boot::start().await;

    metrics::install();
    metrics::identity(&identity);
    metrics::ceremony(&ceremony);
    #[cfg(not(feature = "non-tee"))]
    metrics::guest(&guest);
    tracing::info!(
        height = u32::from(wallet.tip().block_height()),
        hash = %wallet.tip().block_hash(),
        "mint awaiting Zebra tips"
    );

    let mut chain_tip = std::pin::pin!(source.chain_tip());
    let mut mempool = std::pin::pin!(source.mempool());
    let (oracle_tx, oracle) = watch::channel(oracle);
    let (table_tx, protected_names) = watch::channel(protected_names);
    let mut refunds_sent: Vec<(TxId, RefundRequest)> = Vec::new();
    let mut codes_sent: Vec<(TxId, MemoBytes)> = Vec::new();
    let mut challenged: Vec<(TxId, Name)> = Vec::new();
    let mut notes_sent: Vec<(TxId, NameNote, Confirmation)> = Vec::new();
    'run: loop {
        let unlanded = name_notes.unlanded(&registry);
        metrics::requests_in_flight(
            challenges
                .iter()
                .filter(|challenge| {
                    let memo = challenge.encode(&NETWORK);
                    !codes_sent.iter().any(|(_, sent)| *sent == memo)
                })
                .map(|challenge| challenge.request.name())
                .chain(market.names())
                .chain(unlanded.iter().map(|(note, _, _)| note.name())),
            challenges
                .iter()
                .filter(|challenge| {
                    let memo = challenge.encode(&NETWORK);
                    codes_sent.iter().any(|(_, sent)| *sent == memo)
                })
                .map(|challenge| challenge.request.name()),
        );
        let best_height = loop {
            let event = tokio::select! {
                biased;
                tip = chain_tip.next() => {
                    break tip
                        .expect("FATAL: the tip stream never ends")
                        .unwrap_or_else(|error| {
                            panic!("FATAL: Zebra refused the tip stream: {error}")
                        });
                }
                event = mempool.next() => event,
            };
            let raw = match event {
                Some(Ok(raw)) => raw,
                Some(Err(error)) => panic!("FATAL: Zebra refused the mempool stream: {error}"),
                None => unreachable!("the mempool stream never ends"),
            };
            let tip = wallet.tip().block_height();
            let Ok(tx) = Transaction::read(&raw.data[..], BranchId::for_height(&NETWORK, tip))
            else {
                tracing::warn!("Zebra mempool transaction unreadable; skipped");
                continue;
            };
            let txid = tx.txid();
            if challenged.iter().any(|(sent, _)| *sent == txid) {
                continue;
            }
            if tx
                .transparent_bundle()
                .is_some_and(|bundle| bundle.has_inputs())
            {
                continue;
            }
            let mtp_now = mtp
                .next()
                .expect("FATAL: MTP unavailable before a mempool relay");
            let target_height = tip + 1;
            let candidate = request::decrypt_treasury_transaction(&tx, tip, &keys.treasury)
                .into_iter()
                .filter_map(|(paid, memo)| match MintInbound::decode(&NETWORK, &memo) {
                    MintInbound::Request(
                        request @ (Request::Update { .. }
                        | Request::Release { .. }
                        | Request::List { .. }
                        | Request::Auction { .. }
                        | Request::Delist { .. }),
                    ) => Some((request, paid)),
                    _ => None,
                })
                .find_map(|(request, paid)| {
                    let name = request.name();
                    if challenges.holds_name(name)
                        || !market.allows_transition(name)
                        || name_notes.note_pending(name, &registry)
                        || paid < CHALLENGE_FEE
                        || matches!(&request, Request::Update { ua, .. } if keys.registry.receives(ua))
                    {
                        return None;
                    }
                    let ua = registry.record(name)?.ua().clone();
                    registry
                        .allows_challenge(&request, target_height, mtp_now)
                        .is_ok()
                        .then_some((request, ua))
                });
            let Some((request, ua)) = candidate else {
                continue;
            };
            let challenge = challenges.open(request, txid, ua.clone(), mtp_now);
            challenged.push((txid, challenge.request.name().clone()));
            let memo = challenge.encode(&NETWORK);
            if let Some(code_txid) = relay(
                &mut wallet,
                &keys.treasury,
                &sapling_prover,
                &source,
                &ua,
                memo.clone(),
                challenge.request.name(),
            )
            .await
            {
                challenges.sent_to(&challenge.request, &ua);
                codes_sent.push((code_txid, memo));
            }
        };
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
            let rewound = wallet
                .truncate_to(ancestor)
                .expect("FATAL: wallet could not rewind to the common ancestor")
                .block_height();
            registry.truncate_to_height(rewound);

            mtp = MtpTracker::default();
            mtp.backfill(rewound, |height| {
                let source = source.clone();
                async move { source.header_time(height).await }
            })
            .await
            .expect("FATAL: MTP reconstruction after reorg failed");
            challenges = OtpQueue::default();
            codes_sent.clear();
            challenged.clear();
            market.rewind_to(rewound);
            name_notes.rewind_to(rewound);
            name_notes.drop_predecessor_spent(&registry);
            refunds.truncate_to(rewound);
            refunds_sent.retain(|(_, refund)| refund.height() <= rewound);
            tracing::warn!(
                height = u32::from(rewound),
                hash = %wallet.tip().block_hash(),
                "mint rewound to canonical ancestor"
            );
        }

        let previous_day =
            (mtp.next().expect("FATAL: MTP unavailable before catch-up") - birthday).whole_days();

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
            if block.header().prev_block != wallet.tip().block_hash() {
                tracing::warn!(
                    height = u32::from(next_height),
                    "fetched block does not extend the applied chain; re-converging"
                );
                continue 'run;
            }
            let payments = transparent_payments(&block);
            let (arrivals, block_mtp) = sync::apply(
                &keys,
                block,
                next_height,
                &mut wallet,
                &mut registry,
                &mut mtp,
            );
            name_notes.drop_predecessor_spent(&registry);
            let dead_relays = challenges
                .expire(block_mtp)
                .into_iter()
                .filter(|challenge| {
                    codes_sent
                        .iter()
                        .any(|(_, sent)| *sent == challenge.encode(&NETWORK))
                        && !wallet
                            .get_tx_height(challenge.txid())
                            .is_ok_and(|height| height.is_some())
                })
                .count();
            metrics::dead_relays(dead_relays);
            let trigger = next_height + 1;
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
                    || name_notes.note_pending(name, &registry)
                    || registry
                        .allows_challenge(request, trigger, trigger_mtp)
                        .is_err()
                    || *paid < CHALLENGE_FEE
                {
                    continue;
                }
                if challenges
                    .iter()
                    .any(|challenge| challenge.request.same_challenge(request))
                {
                    challenged.push((*txid, request.name().clone()));
                }
                challenges.paid_by(request, *txid);
            }
            market.expire(block_mtp);
            market.reconcile(&registry);
            for (txid, inbound, paid) in arrivals {
                match inbound {
                    MintInbound::Request(
                        request @ (Request::List { .. } | Request::Auction { .. }),
                    ) => {
                        let name = request.name();
                        if challenged
                            .iter()
                            .any(|(sent, challenged)| *sent == txid && challenged == name)
                        {
                            continue;
                        }
                        let listing = match &request {
                            Request::List {
                                name,
                                ua,
                                pay_to,
                                price,
                            } => registry.authorize_list(name, ua, *pay_to, *price, trigger_mtp),
                            Request::Auction {
                                name,
                                ua,
                                pay_to,
                                terms,
                            } => registry.authorize_auction(
                                name,
                                ua,
                                *pay_to,
                                terms,
                                trigger_mtp,
                                next_height,
                            ),
                            Request::Claim { .. }
                            | Request::Update { .. }
                            | Request::Release { .. }
                            | Request::Delist { .. }
                            | Request::Buy { .. } => {
                                unreachable!("only a list or an auction reaches this arm")
                            }
                        };
                        if let Err(refusal) = listing {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "list fee kept: {refusal}"
                            );
                            continue;
                        }
                        if paid < CHALLENGE_FEE || name_notes.note_pending(name, &registry) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "list fee kept: listing not opened"
                            );
                            continue;
                        }
                        if !market.allows_transition(name) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "list fee kept: a buy is open"
                            );
                            continue;
                        }
                        challenges.open(request.clone(), txid, request.ua().clone(), trigger_mtp);
                        challenges.paid_by(&request, txid);
                        challenged.push((txid, name.clone()));
                    }
                    MintInbound::Request(Request::Delist { name, ua }) => {
                        if challenged
                            .iter()
                            .any(|(sent, challenged)| *sent == txid && *challenged == name)
                        {
                            continue;
                        }
                        if let Err(refusal) = registry.authorize_delist(&name, &ua, trigger_mtp) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "delist fee kept: {refusal}"
                            );
                            continue;
                        }
                        if paid < CHALLENGE_FEE || name_notes.note_pending(&name, &registry) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "delist fee kept: listing unchanged"
                            );
                            continue;
                        }
                        if !market.allows_transition(&name) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "delist fee kept: a buy is open"
                            );
                            continue;
                        }
                        let controller = ua.clone();
                        let request = Request::Delist { name, ua };
                        challenges.open(request.clone(), txid, controller, trigger_mtp);
                        challenges.paid_by(&request, txid);
                        challenged.push((txid, request.name().clone()));
                    }
                    MintInbound::Request(Request::Buy { name, ua: buyer }) => {
                        if keys.registry.receives(&buyer) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                "buy fee kept: a Registry address"
                            );
                            continue;
                        }
                        if paid < CHALLENGE_FEE {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                "buy fee kept: sale not opened"
                            );
                            continue;
                        }
                        let opened = match market.allows_buy(&name, &buyer) {
                            Err(refusal) => Err(refusal),
                            Ok(()) => {
                                let terms =
                                    match registry.authorize_buy(&name, next_height, trigger_mtp) {
                                        Ok(terms) if !name_notes.note_pending(&name, &registry) => {
                                            terms
                                        }
                                        Err(RequestRefusal::NotStarted { start }) => {
                                            tracing::info!(
                                                %txid,
                                                name = %name.as_str(),
                                                "buy returned: the auction has not started"
                                            );
                                            let wait = target_time_between(
                                                &NETWORK,
                                                next_height.saturating_sub(MTP_LAG_BLOCKS),
                                                start,
                                            );
                                            refunds.auction_not_started(
                                                txid,
                                                &buyer,
                                                &name,
                                                next_height,
                                                paid,
                                                start,
                                                trigger_mtp
                                                    + time::Duration::try_from(wait).expect(
                                                        "a listed auction starts within 99 years",
                                                    ),
                                            );
                                            continue;
                                        }
                                        Err(refusal) => {
                                            tracing::info!(
                                                %txid,
                                                name = %name.as_str(),
                                                paid = paid.into_u64(),
                                                "buy fee kept: {refusal}"
                                            );
                                            continue;
                                        }
                                        Ok(_) => {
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
                                    &buyer,
                                    txid,
                                    terms,
                                    OtpCode::generate(),
                                    trigger_mtp,
                                )
                            }
                        };
                        let lag = time::Duration::try_from(target_time_between(
                            &NETWORK,
                            next_height.saturating_sub(MTP_LAG_BLOCKS),
                            next_height,
                        ))
                        .expect("the MTP lag is a few minutes");
                        match opened {
                            Ok(_) => challenges.remove(&name),
                            Err(MarketRefusal::Held { until }) => {
                                tracing::info!(
                                    %txid,
                                    name = %name.as_str(),
                                    "buy returned: the name is held"
                                );
                                refunds.reserved_by_another_buyer(
                                    txid,
                                    &buyer,
                                    &name,
                                    next_height,
                                    paid,
                                    until + lag,
                                );
                            }
                            Err(MarketRefusal::HeldByYou { until }) => {
                                tracing::info!(
                                    %txid,
                                    name = %name.as_str(),
                                    "buy returned: the buyer already holds the name"
                                );
                                refunds.reserved_by_you(
                                    txid,
                                    &buyer,
                                    &name,
                                    next_height,
                                    paid,
                                    until + lag,
                                );
                            }
                            Err(MarketRefusal::Sold) => {
                                tracing::info!(
                                    %txid,
                                    name = %name.as_str(),
                                    "buy returned: the name is already bought"
                                );
                                refunds.already_bought(txid, &buyer, &name, next_height, paid);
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
                    MintInbound::Request(Request::Claim {
                        name,
                        ua,
                        term,
                        code,
                    }) => {
                        if keys.registry.receives(&ua) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                "claim to a Registry address; payment kept"
                            );
                            continue;
                        }
                        let protected = protected_names.borrow().is_protected(&name, trigger_mtp);
                        if protected && code.is_none() {
                            refunds.needs_access_code(txid, &ua, &name, next_height, paid);
                            continue;
                        }
                        let Some(price) = oracle.borrow().quote(&name, term) else {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                "quote above the money supply; payment kept"
                            );
                            continue;
                        };
                        let claim_note = match registry.authorize_claim(
                            name.clone(),
                            ua.clone(),
                            term,
                            trigger_mtp,
                        ) {
                            Ok(claim_note) => claim_note,
                            Err(RequestRefusal::Unavailable) => {
                                refunds.already_registered(txid, &ua, &name, next_height, paid);
                                continue;
                            }
                            Err(refusal) => {
                                tracing::info!(
                                    %txid,
                                    name = %name.as_str(),
                                    paid = paid.into_u64(),
                                    "claim fee kept: {refusal}"
                                );
                                continue;
                            }
                        };
                        if name_notes.note_pending(&name, &registry) {
                            refunds.claim_came_first(txid, &ua, &name, next_height, paid);
                            continue;
                        }
                        if paid < price {
                            refunds.claim_underpaid(txid, &ua, &name, next_height, paid, price);
                            continue;
                        }
                        if protected && !access_code_key.accepts(&name, code.as_ref()) {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                paid = paid.into_u64(),
                                ua = %ua.encode(&NETWORK.network_type()),
                                "access code refused; payment kept"
                            );
                            continue;
                        }
                        let confirmation = Confirmation::claimed(&claim_note, txid, paid);
                        if name_notes.admit(next_height, claim_note, confirmation, &registry) {
                            challenges.remove(&name);
                        } else {
                            refunds.claim_came_first(txid, &ua, &name, next_height, paid);
                        }
                    }
                    MintInbound::Request(
                        request @ (Request::Update { .. } | Request::Release { .. }),
                    ) => {
                        if challenged
                            .iter()
                            .any(|(sent, name)| *sent == txid && name == request.name())
                        {
                            continue;
                        }
                        if let Request::Update { ua, .. } = &request {
                            if keys.registry.receives(ua) {
                                tracing::info!(
                                    %txid,
                                    name = %request.name().as_str(),
                                    paid = paid.into_u64(),
                                    "update to a Registry address; payment kept"
                                );
                                continue;
                            }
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
                        let Some(record) = registry.record(name).filter(|_| {
                            !name_notes.note_pending(name, &registry)
                                && registry
                                    .allows_challenge(&request, trigger, trigger_mtp)
                                    .is_ok()
                        }) else {
                            tracing::info!(
                                %txid,
                                name = %request.name().as_str(),
                                paid = paid.into_u64(),
                                "challenge not authorized"
                            );
                            continue;
                        };
                        if paid < CHALLENGE_FEE {
                            tracing::info!(
                                %txid,
                                name = %request.name().as_str(),
                                paid = paid.into_u64(),
                                "below the challenge fee"
                            );
                            continue;
                        }
                        challenges.open(request.clone(), txid, record.ua().clone(), trigger_mtp);
                        challenges.paid_by(&request, txid);
                        challenged.push((txid, request.name().clone()));
                    }
                    MintInbound::Response(response) => {
                        let (name, ua) = (response.name(), response.ua());
                        if !market.allows_transition(name) {
                            challenges.remove(name);
                            refunds.buy_in_progress(txid, ua, name, next_height, paid);
                            continue;
                        }
                        let Some(sent) = challenges.answer(
                            &response,
                            |challenge| {
                                let memo = challenge.encode(&NETWORK);
                                codes_sent.iter().any(|(_, sent)| *sent == memo)
                            },
                            |request| {
                                wallet
                                    .get_tx_height(request)
                                    .is_ok_and(|height| height.is_some())
                            },
                        ) else {
                            refunds.code_not_matched(txid, ua, name, next_height, paid);
                            continue;
                        };
                        let name = sent.request.name();
                        let controller = sent.controller();
                        let rest = match &sent.request {
                            Request::Update { term, .. } if *term != Term::Existing => {
                                match oracle.borrow().quote(name, *term) {
                                    Some(price) if paid >= price => Zatoshis::ZERO,
                                    Some(price) => {
                                        refunds.renewal_underpaid(
                                            txid,
                                            controller,
                                            name,
                                            next_height,
                                            paid,
                                            price,
                                        );
                                        continue;
                                    }
                                    None => {
                                        refunds.not_authorized(
                                            txid,
                                            controller,
                                            name,
                                            next_height,
                                            paid,
                                        );
                                        continue;
                                    }
                                }
                            }
                            _ => paid,
                        };
                        let refund_amount = refund_output(rest).unwrap_or(Zatoshis::ZERO);
                        let authorized_name_note = match &sent.request {
                            Request::Update { name, ua, term } => registry
                                .authorize_update(name, ua, *term, block_mtp)
                                .map(|note| {
                                    let confirmation = Confirmation::updated(
                                        &note,
                                        controller,
                                        *term,
                                        txid,
                                        paid,
                                        refund_amount,
                                    );
                                    (note, confirmation)
                                }),
                            Request::Release { name, ua } => {
                                registry.authorize_release(name, ua, block_mtp).map(|note| {
                                    let confirmation = Confirmation::released(
                                        &note,
                                        controller,
                                        txid,
                                        refund_amount,
                                    );
                                    (note, confirmation)
                                })
                            }
                            Request::List {
                                name,
                                ua,
                                pay_to,
                                price,
                            } => registry
                                .authorize_list(name, ua, *pay_to, *price, block_mtp)
                                .map(|note| {
                                    let confirmation = Confirmation::listed(
                                        &note,
                                        controller,
                                        txid,
                                        refund_amount,
                                    );
                                    (note, confirmation)
                                }),
                            Request::Auction {
                                name,
                                ua,
                                pay_to,
                                terms,
                            } => registry
                                .authorize_auction(name, ua, *pay_to, terms, block_mtp, next_height)
                                .map(|note| {
                                    let confirmation = Confirmation::listed(
                                        &note,
                                        controller,
                                        txid,
                                        refund_amount,
                                    );
                                    (note, confirmation)
                                }),
                            Request::Delist { name, ua } => {
                                registry.authorize_delist(name, ua, block_mtp).map(|note| {
                                    let confirmation = Confirmation::delisted(
                                        &note,
                                        controller,
                                        txid,
                                        refund_amount,
                                    );
                                    (note, confirmation)
                                })
                            }
                            Request::Claim { .. } | Request::Buy { .. } => {
                                unreachable!("a claim or a buy never has a challenge")
                            }
                        };
                        let Ok((note, confirmation)) = authorized_name_note else {
                            tracing::debug!(
                                %txid,
                                name = %name.as_str(),
                                queued = name_notes.note_pending(name, &registry),
                                "transition refused; OTP spent"
                            );
                            if name_notes.note_pending(name, &registry) {
                                refunds.request_came_first(
                                    txid,
                                    controller,
                                    name,
                                    next_height,
                                    paid,
                                );
                            } else {
                                refunds.not_authorized(txid, controller, name, next_height, paid);
                            }
                            continue;
                        };
                        if !name_notes.admit(next_height, note, confirmation, &registry) {
                            tracing::debug!(
                                %txid,
                                name = %name.as_str(),
                                queued = true,
                                "transition refused; OTP spent"
                            );
                            refunds.request_came_first(txid, controller, name, next_height, paid);
                            continue;
                        }
                        if let Request::Release { .. } = &sent.request {
                            tracing::info!(
                                %txid,
                                name = %name.as_str(),
                                "voluntary release authorized"
                            );
                        }
                        challenges.remove(name);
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

        let today = (mtp_now - birthday).whole_days();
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

        challenged.retain(|(txid, _)| {
            !wallet
                .get_tx_height(*txid)
                .is_ok_and(|height| height.is_some())
        });

        let buy_codes = market.codes();
        let mut unmined_codes = Vec::new();
        codes_sent.retain(|(code_txid, sent)| {
            if !challenges
                .iter()
                .any(|challenge| challenge.encode(&NETWORK) == *sent)
                && !buy_codes.iter().any(|otp| otp.encode(&NETWORK) == *sent)
            {
                return false;
            }
            if wallet
                .get_tx_height(*code_txid)
                .is_ok_and(|height| height.is_some())
            {
                return true;
            }
            let Ok(Some(tx)) = wallet.get_transaction(*code_txid) else {
                return false;
            };
            let expiry = tx.expiry_height();
            if u32::from(expiry) != 0 && expiry <= tip {
                return false;
            }
            unmined_codes.push(tx);
            true
        });
        for tx in unmined_codes {
            source.submit(&tx, "otp").await;
        }

        let unsent: Vec<(Request, MemoBytes)> = challenges
            .iter()
            .map(|challenge| (challenge.request.clone(), challenge.encode(&NETWORK)))
            .filter(|(_, memo)| !codes_sent.iter().any(|(_, sent)| sent == memo))
            .collect();
        for (request, memo) in unsent {
            let name = request.name();
            if !market.allows_transition(name) || name_notes.note_pending(name, &registry) {
                continue;
            }
            let Some(record) = registry.record(name).filter(|_| {
                registry
                    .allows_challenge(&request, target_height, mtp_now)
                    .is_ok()
            }) else {
                continue;
            };
            if let Some(code_txid) = relay(
                &mut wallet,
                &keys.treasury,
                &sapling_prover,
                &source,
                record.ua(),
                memo.clone(),
                name,
            )
            .await
            {
                challenges.sent_to(&request, record.ua());
                codes_sent.push((code_txid, memo));
            }
        }

        for otp in buy_codes {
            let memo = otp.encode(&NETWORK);
            if codes_sent.iter().any(|(_, sent)| *sent == memo) {
                continue;
            }
            if let Some(code_txid) = relay(
                &mut wallet,
                &keys.treasury,
                &sapling_prover,
                &source,
                &otp.ua,
                memo.clone(),
                &otp.name,
            )
            .await
            {
                codes_sent.push((code_txid, memo));
            }
        }

        for (note, paid_at, confirmation) in market.poll(&registry, tip) {
            let name = note.name().clone();
            if name_notes.admit(paid_at, note, confirmation, &registry) {
                challenges.remove(&name);
            }
        }

        if let Some(floor) = wallet.retained_floor() {
            name_notes.settle(&registry, floor);
        }

        let mut unmined_notes = Vec::new();
        notes_sent.retain(|(note_txid, note, confirmation)| {
            let Ok(Some(tx)) = wallet.get_transaction(*note_txid) else {
                return false;
            };
            if wallet
                .get_tx_height(*note_txid)
                .is_ok_and(|height| height.is_some())
            {
                return name_notes.holds(note, confirmation);
            }
            let expiry = tx.expiry_height();
            if u32::from(expiry) != 0 && expiry <= tip {
                return false;
            }
            if name_notes.holds(note, confirmation) {
                unmined_notes.push((tx, note.name().clone()));
            }
            true
        });
        let live: Vec<Name> = unmined_notes.iter().map(|(_, name)| name.clone()).collect();
        for (tx, name) in unmined_notes {
            if source.submit(&tx, "NameNote").await {
                tracing::info!(
                    txid = %tx.txid(),
                    name = %name.as_str(),
                    "NameNote order sent"
                );
            }
        }

        for (name, release_note) in registry.releases_due(mtp_now) {
            if name_notes.note_pending(&name, &registry) || !market.allows_transition(&name) {
                continue;
            }
            tracing::info!(name = %name.as_str(), "lifecycle release authorized");
            let confirmation = Confirmation::expired(&release_note);
            if name_notes.admit(tip, release_note, confirmation, &registry) {
                challenges.remove(&name);
            }
        }

        for (note, _, confirmation) in name_notes.unlanded(&registry) {
            if live.contains(note.name()) {
                continue;
            }
            let authority_nf = match note.prev() {
                None => {
                    if !registry.is_available(note.name()) {
                        tracing::debug!(
                            name = %note.name().as_str(),
                            "claim order dropped: the name is live on the chain"
                        );
                        name_notes.drop_note(&note);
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
                }
                Some(_) => registry
                    .record(note.name())
                    .and_then(|record| record.nullifier(&note))
                    .expect(
                        "FATAL: A Name Note order tried to spend a Name Note that is already spent",
                    ),
            };
            let (transaction, fee) = match assemble::prepare(
                &mut wallet,
                &keys,
                &sapling_prover,
                note.clone(),
                &confirmation,
                authority_nf,
                tip,
                target_height,
            ) {
                Ok(transaction) => transaction,
                Err(assemble::PrepareError::FeeUnfunded) => {
                    tracing::debug!(
                        name = %note.name().as_str(),
                        "NameNote order awaits Treasury fee funds"
                    );
                    continue;
                }
                Err(assemble::PrepareError::AuthorityUnavailable) => {
                    tracing::debug!(
                        name = %note.name().as_str(),
                        "NameNote order awaits its authority note"
                    );
                    continue;
                }
                Err(error) => {
                    tracing::error!(
                        %error,
                        name = %note.name().as_str(),
                        "NameNote order could not be built"
                    );
                    continue;
                }
            };

            assemble::record_sent(&mut wallet, &transaction, target_height, fee);
            notes_sent.push((transaction.txid(), note.clone(), confirmation.clone()));
            if source.submit(&transaction, "NameNote").await {
                tracing::info!(
                    txid = %transaction.txid(),
                    name = %note.name().as_str(),
                    "NameNote order sent"
                );
            } else {
                tracing::error!(
                    txid = %transaction.txid(),
                    name = %note.name().as_str(),
                    "NameNote submission refused; sent again each block until it expires"
                );
            }
        }

        let floor = wallet.retained_floor();
        refunds_sent.retain(|(txid, refund)| {
            if let Ok(Some(mined)) = wallet.get_tx_height(*txid) {
                if floor.is_none_or(|floor| mined > floor) {
                    return true;
                }
                tracing::info!(%txid, payment = %refund.payment(), "refund settled");
                return false;
            }
            let Ok(Some(tx)) = wallet.get_transaction(*txid) else {
                tracing::error!(
                    %txid,
                    payment = %refund.payment(),
                    "sent refund missing from the wallet; not built again"
                );
                return false;
            };
            let expiry = tx.expiry_height();
            if u32::from(expiry) == 0 || expiry > tip {
                return true;
            }
            tracing::warn!(
                %txid,
                payment = %refund.payment(),
                "refund expired unmined; due again"
            );
            refunds.readmit(refund.clone());
            false
        });
        for (txid, _) in &refunds_sent {
            if wallet
                .get_tx_height(*txid)
                .is_ok_and(|mined| mined.is_none())
            {
                if let Ok(Some(tx)) = wallet.get_transaction(*txid) {
                    source.submit(&tx, "refund").await;
                }
            }
        }

        for refund in refunds.due(tip) {
            match issue_refund(&mut wallet, &keys.treasury, &sapling_prover, &refund) {
                Ok(Some(tx)) => {
                    refunds.paid(&refund);
                    refunds_sent.push((tx.txid(), refund));
                    source.submit(&tx, "refund").await;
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

        if today > previous_day && refunds.is_empty() && refunds_sent.is_empty() {
            match sweep_to_vault(&mut wallet, &keys.treasury, &sapling_prover) {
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
