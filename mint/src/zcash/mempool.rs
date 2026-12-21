use futures_util::{stream, Stream};
use tokio::time::sleep;
use tonic::codec::Streaming;
use zebra_indexer_proto::lightwalletd::{Empty, RawTransaction};

use super::{CanonicalBlockSource, TransportError, RETRY_PAUSE};

impl CanonicalBlockSource {
    pub fn mempool(&self) -> impl Stream<Item = Result<RawTransaction, TransportError>> {
        stream::unfold(
            (self.clone(), None),
            |(source, mut open): (Self, Option<Streaming<RawTransaction>>)| async move {
                loop {
                    let next = async {
                        let stream = match &mut open {
                            Some(stream) => stream,
                            None => open.insert(
                                source
                                    .lightwalletd
                                    .clone()
                                    .get_mempool_stream(Empty {})
                                    .await?
                                    .into_inner(),
                            ),
                        };
                        stream.message().await
                    }
                    .await;
                    match next {
                        Ok(Some(raw)) => return Some((Ok(raw), (source, open))),
                        Ok(None) => tracing::debug!("Zebra mempool stream ended; reopening"),
                        Err(status) => {
                            let error = TransportError::from(status);
                            if !error.is_retryable() {
                                return Some((Err(error), (source, None)));
                            }
                            tracing::warn!(%error, "Zebra mempool stream failed; reopening");
                        }
                    }
                    open = None;
                    sleep(RETRY_PAUSE).await;
                }
            },
        )
    }
}
