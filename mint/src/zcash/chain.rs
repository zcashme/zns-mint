use std::time::Duration;

use futures_util::{stream, FutureExt as _, Stream, StreamExt as _};
use tokio::time::sleep;
use tonic::codec::Streaming;
use tonic::transport::{Endpoint, Error as TonicError};
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::proto::service;
use zcash_primitives::block::{Block, BlockHash};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::constants::MAX_BLOCK_BYTES;
use zebra_indexer_proto::lightwalletd::{BlockId, ChainSpec, TreeState};
use zebra_indexer_proto::{
    BlockAndHash, BlockHashAndHeight, BlockRequest, Empty, HashOrHeight, LightwalletdClient,
    ZebraClient,
};

use super::{
    not_on_best_chain, CanonicalBlockSource, TransportError, REQUEST_TIMEOUT, RETRY_PAUSE,
};
use crate::NETWORK;

#[cfg(not(all(feature = "testnet", not(feature = "regtest"))))]
const ZEBRA_INDEXER_URL: &str = "http://127.0.0.1:8230";
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
const ZEBRA_INDEXER_URL: &str = "http://127.0.0.1:18230";

#[cfg(not(all(feature = "testnet", not(feature = "regtest"))))]
const ZEBRA_LIGHTWALLETD_URL: &str = "http://127.0.0.1:9067";
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
const ZEBRA_LIGHTWALLETD_URL: &str = "http://127.0.0.1:19067";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);

const GRPC_MAX_RESPONSE_BYTES: usize = 2 * MAX_BLOCK_BYTES;

#[derive(Clone)]
pub struct ChainClient(pub(crate) ZebraClient);

fn endpoint(url: &'static str) -> Endpoint {
    Endpoint::from_static(url)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
}

pub(crate) async fn connect_lightwalletd() -> Result<LightwalletdClient, TonicError> {
    let client = LightwalletdClient::connect(endpoint(ZEBRA_LIGHTWALLETD_URL))
        .await?
        .max_decoding_message_size(GRPC_MAX_RESPONSE_BYTES);
    Ok(client)
}

impl ChainClient {
    pub(crate) async fn connect() -> Result<Self, TonicError> {
        let client = ZebraClient::connect(endpoint(ZEBRA_INDEXER_URL))
            .await?
            .max_decoding_message_size(GRPC_MAX_RESPONSE_BYTES);
        Ok(Self(client))
    }

    pub(crate) async fn block_and_hash(
        &mut self,
        height: BlockHeight,
    ) -> Result<BlockAndHash, TransportError> {
        let request = BlockRequest::new(HashOrHeight::Height(u32::from(height)))
            .ok_or(TransportError::NotOnBestChain)?;
        Ok(self
            .0
            .get_block(request)
            .await
            .map_err(|status| not_on_best_chain(status.into()))?
            .into_inner())
    }

    pub(crate) async fn chain_tip_change_stream(&mut self) -> Result<TipStream, TransportError> {
        self.0
            .chain_tip_change(Empty {})
            .await
            .map(|r| r.into_inner())
            .map_err(TransportError::from)
    }
}

pub(crate) type TipStream = Streaming<BlockHashAndHeight>;

impl CanonicalBlockSource {
    pub fn chain_tip(&self) -> impl Stream<Item = Result<BlockHeight, TransportError>> {
        stream::unfold(
            (self.clone(), None),
            |(source, mut open): (Self, Option<TipStream>)| async move {
                loop {
                    let stream = match &mut open {
                        Some(stream) => stream,
                        None => {
                            sleep(RETRY_PAUSE).await;
                            match source.chain.clone().chain_tip_change_stream().await {
                                Ok(stream) => open.insert(stream),
                                Err(error) if error.is_retryable() => {
                                    tracing::warn!(
                                        %error,
                                        "Zebra tip stream unavailable; reconnecting"
                                    );
                                    continue;
                                }
                                Err(error) => return Some((Err(error), (source, None))),
                            }
                        }
                    };
                    let mut next = stream.next().await;
                    while let Some(Ok(_)) = next {
                        match stream.next().now_or_never() {
                            Some(queued) => next = queued,
                            None => break,
                        }
                    }
                    match next {
                        Some(Ok(change)) => {
                            let height = BlockHeight::from_u32(change.height);
                            tracing::info!(height = u32::from(height), "tip notification received");
                            return Some((Ok(height), (source, open)));
                        }
                        Some(Err(status)) => {
                            let error = TransportError::from(status);
                            if !error.is_retryable() {
                                return Some((Err(error), (source, None)));
                            }
                            tracing::warn!(
                                %error,
                                "Zebra tip stream failed; reading the tip, then repairing"
                            );
                        }
                        None => {
                            tracing::warn!(
                                "Zebra tip stream ended; reading the tip, then repairing"
                            )
                        }
                    }
                    let best = source.canonical_tip().await.map(|(height, _)| height);
                    return Some((best, (source, None)));
                }
            },
        )
    }
}

fn block_from_wire<P: Parameters>(
    data: &[u8],
    network: &P,
    height: BlockHeight,
) -> Result<Block, TransportError> {
    let block = Block::read(data, network)
        .map_err(|_| TransportError::BadNodeData("indexer block parse"))?;
    if block.claimed_height() != height {
        return Err(TransportError::BadNodeData(
            "indexer block answered a different height than requested",
        ));
    }
    Ok(block)
}

impl CanonicalBlockSource {
    pub async fn exact_tip(&self) -> Result<(BlockHeight, BlockHash), TransportError> {
        let tip = self
            .lightwalletd
            .clone()
            .get_latest_block(ChainSpec {})
            .await?
            .into_inner();
        let height = u32::try_from(tip.height)
            .map_err(|_| TransportError::BadNodeData("latest block height"))?;
        let hash = tip
            .hash_internal_order()
            .ok_or(TransportError::BadNodeData("latest block hash"))?;
        Ok((BlockHeight::from_u32(height), BlockHash(*hash)))
    }

    pub async fn canonical_tip(&self) -> Result<(BlockHeight, BlockHash), TransportError> {
        loop {
            match self.exact_tip().await {
                Ok(tip) => return Ok(tip),
                Err(error) if error.is_retryable() => {
                    tracing::warn!(%error, "exact Zebra tip unavailable; retrying");
                    sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub async fn get_block(&self, height: BlockHeight) -> Result<Block, TransportError> {
        let fetched = self.chain.clone().block_and_hash(height).await?;
        block_from_wire(&fetched.data, &NETWORK, height)
    }

    pub async fn canonical_block(&self, height: BlockHeight) -> Result<Block, TransportError> {
        loop {
            match self.get_block(height).await {
                Ok(block) => return Ok(block),
                Err(error) if error.is_retryable() => {
                    tracing::warn!(
                        %error,
                        height = u32::from(height),
                        "canonical block unavailable; retrying"
                    );
                    sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub async fn chain_state_at(&self, height: BlockHeight) -> Result<ChainState, TransportError> {
        let request =
            BlockId::from_height(u32::from(height)).ok_or(TransportError::NotOnBestChain)?;
        let response = self
            .lightwalletd
            .clone()
            .get_tree_state(request)
            .await
            .map_err(|status| not_on_best_chain(status.into()))?
            .into_inner();

        if response.height != u64::from(u32::from(height)) {
            return Err(TransportError::BadNodeData(
                "tree state answered a different height than requested",
            ));
        }

        chain_state_from_tree_state(response)
    }

    pub async fn header_time(&self, height: BlockHeight) -> Result<u32, TransportError> {
        loop {
            match self.get_block(height).await {
                Ok(block) => return Ok(block.header().time),
                Err(error)
                    if error.is_retryable() || matches!(&error, TransportError::NotOnBestChain) =>
                {
                    tracing::warn!(
                        %error,
                        height = u32::from(height),
                        "MTP header unavailable or off the best chain; retrying"
                    );
                    sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

fn chain_state_from_tree_state(response: TreeState) -> Result<ChainState, TransportError> {
    if response.sapling_tree.is_empty() {
        return Err(TransportError::BadNodeData("missing Sapling tree"));
    }
    if response.orchard_tree.is_empty() {
        return Err(TransportError::BadNodeData("missing Orchard tree"));
    }
    if response.ironwood_tree.is_empty() {
        return Err(TransportError::BadNodeData("missing Ironwood tree"));
    }
    service::TreeState {
        network: response.network,
        height: response.height,
        hash: response.hash,
        time: response.time,
        sapling_tree: response.sapling_tree,
        orchard_tree: response.orchard_tree,
        ironwood_tree: response.ironwood_tree,
    }
    .to_chain_state()
    .map_err(|error| TransportError::BadCheckpoint(error.to_string()))
}
