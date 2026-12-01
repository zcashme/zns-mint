//! The best chain: where it is, and what's in it.

use std::time::Duration;

use futures_util::{FutureExt as _, StreamExt as _};
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::proto::service;
use zcash_primitives::block::{Block, BlockHash};
use zcash_protocol::consensus::{BlockHeight, Parameters};
use zcash_protocol::constants::MAX_BLOCK_BYTES;

use crate::boot::NETWORK;
use zebra_indexer_proto::lightwalletd::{BlockId, ChainSpec, TreeState};
use zebra_indexer_proto::{
    BlockAndHash, BlockHashAndHeight, BlockRequest, Empty, HashOrHeight, LightwalletdClient,
    ZebraClient,
};

use super::{
    not_on_best_chain, CanonicalBlockSource, TransportError, REQUEST_TIMEOUT, RETRY_PAUSE,
};

/// The indexer's gRPC endpoint.
#[cfg(not(all(feature = "testnet", not(feature = "regtest"))))]
const ZEBRA_INDEXER_URL: &str = "http://127.0.0.1:8230";
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
const ZEBRA_INDEXER_URL: &str = "http://127.0.0.1:18230";

/// zebrad's lightwalletd `CompactTxStreamer` gRPC endpoint.
#[cfg(not(all(feature = "testnet", not(feature = "regtest"))))]
const ZEBRA_LIGHTWALLETD_URL: &str = "http://127.0.0.1:9067";
#[cfg(all(feature = "testnet", not(feature = "regtest")))]
const ZEBRA_LIGHTWALLETD_URL: &str = "http://127.0.0.1:19067";

/// TCP connect timeout for a fresh gRPC connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Keep-alive ping interval on the gRPC connection.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Unanswered keep-alive pings before the connection is declared dead.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);

/// The gRPC answer bound: a consensus-max block fits twice over —
/// 4,000,000 bytes, strictly tighter than tonic's 4 MiB default, so the
/// limit is ours in effect as well as by declaration.
const GRPC_MAX_RESPONSE_BYTES: usize = 2 * MAX_BLOCK_BYTES;

/// A client for the node's gRPC announcements about the chain.
#[derive(Clone)]
pub struct ChainClient(pub(crate) ZebraClient);

/// A gRPC endpoint on the local Zebra, keep-alive on: a stream hangs
/// silently on a dead peer otherwise.
fn endpoint(url: &'static str) -> tonic::transport::Endpoint {
    tonic::transport::Endpoint::from_static(url)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
}

/// Connects to zebrad's `CompactTxStreamer`.
pub(crate) async fn connect_lightwalletd() -> Result<LightwalletdClient, tonic::transport::Error> {
    let client = LightwalletdClient::connect(endpoint(ZEBRA_LIGHTWALLETD_URL))
        .await?
        .max_decoding_message_size(GRPC_MAX_RESPONSE_BYTES);
    Ok(client)
}

impl ChainClient {
    /// Connects to the indexer's gRPC endpoint.
    pub(crate) async fn connect() -> Result<Self, tonic::transport::Error> {
        let client = ZebraClient::connect(endpoint(ZEBRA_INDEXER_URL))
            .await?
            .max_decoding_message_size(GRPC_MAX_RESPONSE_BYTES);
        Ok(Self(client))
    }

    /// One `Indexer.GetBlock` by height: the block's raw consensus bytes
    /// and its wire hash, from the node's best chain. A miss answers
    /// `not_found` — the verdict [`not_on_best_chain`] turns into a
    /// re-converge, never a retry. A height above the highest Zebra serves
    /// is that same verdict.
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

pub(crate) type TipStream = tonic::codec::Streaming<BlockHashAndHeight>;

/// A tip announcement, decoded: `(height, hash)` from one message.
/// A malformed hash is bad node data — the typed verdict, never a panic.
pub(crate) fn tip_height_hash(
    tip: &BlockHashAndHeight,
) -> Result<(BlockHeight, BlockHash), TransportError> {
    let hash = tip
        .hash_display_order()
        .map(block_hash_from_display)
        .ok_or(TransportError::BadNodeData("tip hash length"))?;
    Ok((BlockHeight::from_u32(tip.height), hash))
}

// ============================================================================
// The tip session — the stream's one owner
// ============================================================================

/// The tip stream's one owner: subscription, client, repair.
pub struct TipSession {
    client: ChainClient,
    stream: TipStream,
}

impl TipSession {
    pub async fn open(client: ChainClient) -> Result<Self, TransportError> {
        let stream = Self::subscribe(client.clone()).await?;
        Ok(Self { client, stream })
    }

    /// One tip per wake-up: the newest queued announcement, or a
    /// canonical-tip read when the stream dies or the push is malformed.
    pub async fn next_tip(
        &mut self,
        source: &CanonicalBlockSource,
    ) -> Result<(BlockHeight, BlockHash), TransportError> {
        let mut next = self.stream.next().await;
        while let Some(Ok(_)) = next {
            match self.stream.next().now_or_never() {
                Some(queued) => next = queued,
                None => break,
            }
        }
        match next {
            // A push: Zebra's own state watch, read at wake time.
            Some(Ok(notification)) => match tip_height_hash(&notification) {
                Ok(tip) => {
                    tracing::info!(height = u32::from(tip.0), "tip notification received");
                    Ok(tip)
                }
                // Bad node data: fall back to the read.
                Err(error) => {
                    tracing::warn!(%error, "Zebra tip announcement malformed; using canonical tip");
                    source.canonical_tip().await
                }
            },
            // The stream died: read the tip first, then resubscribe. A
            // verdict is not a death: no reopen changes it.
            Some(Err(status)) => {
                let error = TransportError::from(status);
                if !error.is_retryable() {
                    tracing::error!(%error, "Zebra refused the tip stream");
                    return Err(error);
                }
                tracing::warn!(%error, "Zebra tip stream failed; reading the tip, then repairing");
                let best = source.canonical_tip().await?;
                self.repair().await?;
                Ok(best)
            }
            None => {
                tracing::warn!("Zebra tip stream ended; reading the tip, then repairing");
                let best = source.canonical_tip().await?;
                self.repair().await?;
                Ok(best)
            }
        }
    }

    /// Pause, reopen.
    async fn repair(&mut self) -> Result<(), TransportError> {
        tokio::time::sleep(RETRY_PAUSE).await;
        self.stream = Self::subscribe(self.client.clone())
            .await
            .inspect_err(|error| tracing::error!(%error, "Zebra refused the tip stream"))?;
        Ok(())
    }

    /// Opens the tip stream, retrying while the node is merely unavailable.
    async fn subscribe(mut client: ChainClient) -> Result<TipStream, TransportError> {
        loop {
            match client.chain_tip_change_stream().await {
                Ok(stream) => return Ok(stream),
                Err(error) if error.is_retryable() => {
                    tracing::warn!(%error, "Zebra tip stream unavailable; reconnecting");
                    tokio::time::sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Reverses Zebra's display-order bytes into a `BlockHash`.
pub(crate) fn block_hash_from_display(bytes: &[u8; 32]) -> BlockHash {
    let mut arr = *bytes;
    arr.reverse();
    BlockHash(arr)
}

/// Parses an Indexer block answer under the compiled consensus parameters
/// and refuses an answer that names another height: the node's bytes are
/// adopted only when they are the block we asked for.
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
    /// Returns the exact `(height, hash)` pair for the current best-chain
    /// tip, parsed from one `GetLatestBlock` answer so observations from
    /// different tips cannot be combined.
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

    /// The canonical tip, retrying while the node is merely unavailable.
    pub async fn canonical_tip(&self) -> Result<(BlockHeight, BlockHash), TransportError> {
        loop {
            match self.exact_tip().await {
                Ok(tip) => return Ok(tip),
                Err(error) if error.is_retryable() => {
                    tracing::warn!(%error, "exact Zebra tip unavailable; retrying");
                    tokio::time::sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Fetches a full canonical block by height over the Indexer gRPC —
    /// raw consensus bytes, no hex detour — and parses it under the
    /// compiled consensus parameters. Best-chain membership remains
    /// Zebra's word: the bytes are the state-committed block's own
    /// serialization.
    pub async fn get_block(&self, height: BlockHeight) -> Result<Block, TransportError> {
        let fetched = self.chain.clone().block_and_hash(height).await?;
        block_from_wire(&fetched.data, &NETWORK, height)
    }

    /// The best-chain block at a height, retrying while the node is merely
    /// unavailable.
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
                    tokio::time::sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The shielded tree state at a block, as the upstream [`ChainState`]
    /// — the connection point for `WalletWrite::put_blocks`. A height off
    /// the best chain is [`TransportError::NotOnBestChain`].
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

    /// A best-chain block's header time, for MTP backfill.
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
                    tokio::time::sleep(RETRY_PAUSE).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

// ============================================================================
// Typed responses
// ============================================================================

/// `GetTreeState` as the upstream [`ChainState`], by upstream's own
/// conversion. Every pool's tree is mandatory: Zebra sends an empty string
/// for a pool that is not active yet, which upstream reads as an empty
/// tree.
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
    // The same lightwalletd message, generated by upstream.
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
