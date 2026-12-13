use std::pin::Pin;

use futures_util::{Stream, StreamExt};
use tokio::time::sleep;
use tonic::Code;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::BranchId;
use zebra_indexer_proto::lightwalletd::TxFilter;
use zebra_indexer_proto::{Empty, MempoolChangeKind};

use super::chain::ChainClient;
use super::{CanonicalBlockSource, TransportError, RETRY_PAUSE};

impl ChainClient {
    pub async fn mempool_events(
        &mut self,
    ) -> Result<impl Stream<Item = Result<(MempoolChangeKind, TxId), TransportError>>, TransportError>
    {
        let stream = self
            .0
            .mempool_change(Empty {})
            .await
            .map_err(TransportError::from)?
            .into_inner();

        Ok(stream.map(|result| {
            result.map_err(TransportError::from).and_then(|message| {
                let kind = message
                    .kind()
                    .ok_or(TransportError::BadNodeData("mempool change type"))?;
                let mut txid_bytes = *message
                    .tx_hash_display_order()
                    .ok_or(TransportError::BadNodeData("mempool tx hash"))?;
                txid_bytes.reverse();
                let txid = TxId::from_bytes(txid_bytes);
                Ok((kind, txid))
            })
        }))
    }
}

impl CanonicalBlockSource {
    pub async fn get_raw_transaction(
        &self,
        branch_id: BranchId,
        txid: TxId,
    ) -> Result<Option<Transaction>, TransportError> {
        let filter = TxFilter::from_txid_internal_order(*txid.as_ref());
        match self.lightwalletd.clone().get_transaction(filter).await {
            Ok(response) => {
                let tx = Transaction::read(&response.into_inner().data[..], branch_id)
                    .map_err(|_| TransportError::BadNodeData("GetTransaction parse"))?;
                Ok(Some(tx))
            }
            Err(status) if status.code() == Code::NotFound => Ok(None),
            Err(status) => Err(status.into()),
        }
    }
}

pub(crate) type MempoolStream =
    Pin<Box<dyn Stream<Item = Result<(MempoolChangeKind, TxId), TransportError>> + Send>>;

pub struct MempoolSession {
    client: ChainClient,
    stream: MempoolStream,
}

impl MempoolSession {
    pub async fn open(client: ChainClient) -> Result<Self, TransportError> {
        let stream = Self::subscribe(client.clone()).await?;
        Ok(Self { client, stream })
    }

    pub async fn next(&mut self) -> Result<(MempoolChangeKind, TxId), TransportError> {
        loop {
            match self.stream.next().await {
                Some(Ok(event)) => return Ok(event),
                Some(Err(TransportError::BadNodeData(what))) => {
                    tracing::warn!(what, "Zebra mempool change unreadable; skipped");
                }
                Some(Err(error)) if error.is_retryable() => {
                    tracing::warn!(%error, "Zebra mempool stream failed; repairing");
                    self.repair().await?;
                }
                Some(Err(error)) => return Err(error),
                None => {
                    tracing::warn!("Zebra mempool stream ended; repairing");
                    self.repair().await?;
                }
            }
        }
    }

    async fn repair(&mut self) -> Result<(), TransportError> {
        sleep(RETRY_PAUSE).await;
        self.stream = Self::subscribe(self.client.clone()).await?;
        Ok(())
    }

    async fn subscribe(mut client: ChainClient) -> Result<MempoolStream, TransportError> {
        loop {
            match client.mempool_events().await {
                Ok(stream) => return Ok(Box::pin(stream)),
                Err(error) if error.is_retryable() => {
                    tracing::warn!(%error, "Zebra mempool stream unavailable; reconnecting");
                    sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}
