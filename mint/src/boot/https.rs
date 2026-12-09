//! The mint's HTTPS client.

use std::time::Duration;

use http_body_util::Empty;
use hyper::body::Bytes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};

/// Keeps a connection pooled from one tip to the next.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub type HttpsClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// The one client every HTTPS read goes through.
pub(crate) fn client() -> HttpsClient {
    let connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_only()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_timer(TokioTimer::new())
        .build(connector)
}
