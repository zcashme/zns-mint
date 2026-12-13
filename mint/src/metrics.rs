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

use crate::note::Name;

pub const METRICS_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9464);

const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

const ACCEPT_RETRY_PAUSE: Duration = Duration::from_secs(1);

static IN_FLIGHT: LazyLock<watch::Sender<String>> =
    LazyLock::new(|| watch::channel(String::new()).0);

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

pub fn snapshot(tip: BlockHeight, treasury_zats: u64, oracle_zats_per_usd: u64) {
    metrics::gauge!("zns_mint_chain_tip_height").set(u32::from(tip) as f64);
    metrics::gauge!("zns_mint_treasury_zec").set(treasury_zats as f64 / 1e8);
    metrics::gauge!("zns_mint_oracle_zats_per_usd").set(oracle_zats_per_usd as f64);
}

pub fn requests_in_flight<'a>(
    working: impl IntoIterator<Item = &'a Name>,
    awaiting_response: impl IntoIterator<Item = &'a Name>,
) {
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

fn page(handle: &PrometheusHandle) -> String {
    let mut page = handle.render();
    page.push_str(&IN_FLIGHT.borrow());
    page
}

pub fn identity(identity: &Identity) {
    metrics::gauge!(
        "zns_mint_identity_info",
        "treasury_address" => identity.treasury_address.clone(),
        "registry_ufvk" => identity.registry_ufvk.clone(),
    )
    .set(1);
}

pub struct Identity {
    pub treasury_address: String,
    pub registry_ufvk: String,
}

pub fn ceremony(ceremony: &Ceremony) {
    metrics::gauge!(
        "zns_mint_ceremony_info",
        "seed_fingerprint" => ceremony.seed_fingerprint.clone(),
        "capsule_hash" => ceremony.capsule_hash.clone(),
    )
    .set(1);
}

pub struct Ceremony {
    pub seed_fingerprint: String,
    pub capsule_hash: String,
}

pub fn guest(guest: &Guest) {
    metrics::gauge!(
        "zns_mint_guest_info",
        "measurement" => guest.measurement.clone(),
        "guest_policy" => guest.guest_policy.clone(),
    )
    .set(1);
}

pub struct Guest {
    pub measurement: String,
    pub guest_policy: String,
}

pub fn dead_relays(count: usize) {
    metrics::counter!("zns_mint_otp_dead_relays_total").increment(count as u64);
}
