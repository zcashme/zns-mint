//! The mint's Prometheus surface: tip gauges, boot facts, the requests
//! in flight, and the scrape listener.
//!
//! Zebra's pattern, minus the knobs: the `metrics` facade resolves
//! every call site through the globally installed recorder, so there is
//! no registration plumbing anywhere else in the binary.
//!
//! The endpoint binds all interfaces: the guest has no SSH server, and
//! the only route in is the QEMU host forward of the host's loopback
//! port (zns-deployment `launch/qemu-snp.sh`). Standing rule for this
//! surface: labels carry public data only — account addresses, viewing
//! keys that are public by design, and hardware-attested launch facts.
//! Amended by owner decision for `zns_mint_request_state` (#342): it
//! names every name with a request in flight — public once its Name
//! Note lands; the endpoint stays host-gated.
//!
//! The requests in flight never enter the recorder. The recorder keeps
//! every series it has seen, and a series per name would grow with
//! every name ever requested; instead the loop hands over the whole set
//! once per pass and the listener prints it beside the recorder's text.
//! A name with nothing pending is absent; `1` while the mint holds the
//! next move, `2` while a relayed challenge awaits the owner's OTP
//! response.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::LazyLock;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task;
use tokio::time::sleep;
use zcash_protocol::consensus::BlockHeight;

use crate::mint::Name;

/// Scrape endpoint, reachable from the host through the QEMU forward.
pub const METRICS_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9464);

/// Histogram drain interval; the exporter's own default.
const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Pause after a failed accept. Descriptor exhaustion fails every accept
/// until a connection closes; retrying at once would spin and flood the
/// log.
const ACCEPT_RETRY_PAUSE: Duration = Duration::from_secs(1);

/// The requests in flight at the last pass, as exposition lines.
static IN_FLIGHT: LazyLock<watch::Sender<String>> =
    LazyLock::new(|| watch::channel(String::new()).0);

/// Installs the global recorder and the HTTP listener. Must be called
/// inside the tokio runtime; spawns the listener and upkeep tasks.
/// Panics on bind failure: an unmonitored mint should not boot.
pub fn install() {
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .expect("FATAL: metrics recorder install failed");
    let listener = StdTcpListener::bind(METRICS_ADDR)
        .and_then(|listener| {
            listener.set_nonblocking(true)?;
            TcpListener::from_std(listener)
        })
        .expect("FATAL: metrics endpoint bind failed");
    tokio::spawn(serve(listener, handle.clone()));
    tokio::spawn(async move {
        loop {
            sleep(UPKEEP_INTERVAL).await;
            handle.run_upkeep();
        }
    });
    tracing::info!(addr = %METRICS_ADDR, "metrics endpoint listening");
}

/// Snapshots the three gauges. Called once per applied tip.
pub fn snapshot(tip: BlockHeight, treasury_zats: u64, oracle_zats_per_usd: u64) {
    metrics::gauge!("zns_mint_chain_tip_height").set(u32::from(tip) as f64);
    metrics::gauge!("zns_mint_treasury_zec").set(treasury_zats as f64 / 1e8);
    metrics::gauge!("zns_mint_oracle_zats_per_usd").set(oracle_zats_per_usd as f64);
}

/// Replaces the names in flight. Called once per pass: `working` names
/// every request the mint holds the next move on, `awaiting_response`
/// every relayed challenge.
pub fn requests_in_flight<'a>(
    working: impl IntoIterator<Item = &'a Name>,
    awaiting_response: impl IntoIterator<Item = &'a Name>,
) {
    // One `zns_mint_request_state` sample per name, sorted, each once: a
    // name in several queues is still one request in flight, and a scrape
    // with a repeated series is rejected whole. The mint's move wins: a
    // working name overwrites its `2`. Names are `[a-z0-9]` and need no
    // escaping.
    let mut states: BTreeMap<&str, u8> = awaiting_response
        .into_iter()
        .map(|name| (name.as_str(), 2))
        .collect();
    states.extend(working.into_iter().map(|name| (name.as_str(), 1)));
    let mut exposition = String::new();
    if !states.is_empty() {
        exposition.push_str("# TYPE zns_mint_request_state gauge\n");
        for (name, state) in states {
            exposition.push_str(&format!(
                "zns_mint_request_state{{name=\"{name}\"}} {state}\n"
            ));
        }
    }
    IN_FLIGHT.send_replace(exposition);
}

/// Answers every connection like the exporter's own listener did:
/// `/health` is `OK`, any other path is the page, rendered off the
/// runtime's workers. The timer arms hyper's header-read timeout, so a
/// connection that never sends its request is closed, not held.
async fn serve(listener: TcpListener, handle: PrometheusHandle) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "metrics connection not accepted");
                sleep(ACCEPT_RETRY_PAUSE).await;
                continue;
            }
        };
        let handle = handle.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let health = request.uri().path() == "/health";
                let handle = handle.clone();
                async move {
                    let body = if health {
                        String::from("OK")
                    } else {
                        task::spawn_blocking(move || page(&handle))
                            .await
                            .expect("metrics page render panicked")
                    };
                    let mut response = Response::new(Full::new(Bytes::from(body)));
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                    Ok::<_, Infallible>(response)
                }
            });
            if let Err(error) = http1::Builder::new()
                .timer(TokioTimer::new())
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(%error, "metrics connection closed with an error");
            }
        });
    }
}

/// The recorder's text, then the requests in flight.
fn page(handle: &PrometheusHandle) -> String {
    let mut page = handle.render();
    page.push_str(&IN_FLIGHT.borrow());
    page
}

/// The account identity the attestation binds. Set once at boot.
///
/// The Registry viewing key is public by design: the registry account is
/// name-notes-only and never spends, so the key discloses nothing beyond
/// the public registry log — resolvers run on it.
pub fn identity(identity: &Identity) {
    metrics::gauge!(
        "zns_mint_identity_info",
        "treasury_address" => identity.treasury_address.clone(),
        "registry_ufvk" => identity.registry_ufvk.clone(),
    )
    .set(1);
}

/// The labels of `zns_mint_identity_info`.
pub struct Identity {
    pub treasury_address: String,
    pub registry_ufvk: String,
}

/// The verified fingerprint and hash of the capsule loaded at this boot.
/// Set once at boot; these supply the upgrade manifest's seed fingerprint
/// and source capsule hash. Re-sealing preserves the fingerprint but changes
/// the capsule hash.
pub fn ceremony(ceremony: &Ceremony) {
    metrics::gauge!(
        "zns_mint_ceremony_info",
        "seed_fingerprint" => ceremony.seed_fingerprint.clone(),
        "capsule_hash" => ceremony.capsule_hash.clone(),
    )
    .set(1);
}

/// The labels of `zns_mint_ceremony_info`.
pub struct Ceremony {
    pub seed_fingerprint: String,
    pub capsule_hash: String,
}

/// Hardware-attested launch facts, quoted from the mint's own PSP report.
/// Set once at boot; TEE builds only — non-TEE builds have no report, and
/// the gauge's absence is the dev-mode signal. A verifier compares the
/// measurement against the upgrade manifest's `to_measurement`.
pub fn guest(guest: &Guest) {
    metrics::gauge!(
        "zns_mint_guest_info",
        "measurement" => guest.measurement.clone(),
        "guest_policy" => guest.guest_policy.clone(),
    )
    .set(1);
}

/// The labels of `zns_mint_guest_info`.
pub struct Guest {
    pub measurement: String,
    pub guest_policy: String,
}

/// Counts relayed challenges that expired with their request never
/// mined: relays the Treasury paid for and no request fee paid back.
/// `increase(zns_mint_otp_dead_relays_total[24h])` is the day's count;
/// it stays at zero unless someone kills requests after their relay.
pub fn dead_relays(count: usize) {
    metrics::counter!("zns_mint_otp_dead_relays_total").increment(count as u64);
}
