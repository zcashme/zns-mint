pub mod chain;
pub mod mempool;
pub mod mtp;
pub mod submit;

pub use chain::{ChainClient, TipSession};
pub use mempool::MempoolSession;
pub use submit::SubmitOutcome;
pub use zebra_indexer_proto::MempoolChangeKind;

use std::time::Duration;

use thiserror::Error;
use tonic::{Code, Status};
use zebra_indexer_proto::LightwalletdClient;

pub const RETRY_PAUSE: Duration = Duration::from_secs(5);

pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct CanonicalBlockSource {
    pub(crate) chain: ChainClient,
    pub(crate) lightwalletd: LightwalletdClient,
}

impl CanonicalBlockSource {
    pub fn new(chain: ChainClient, lightwalletd: LightwalletdClient) -> Self {
        Self {
            chain,
            lightwalletd,
        }
    }
}

pub(crate) fn not_on_best_chain(error: TransportError) -> TransportError {
    match error {
        TransportError::Tonic(ref status) if status.code() == Code::NotFound => {
            TransportError::NotOnBestChain
        }
        error => error,
    }
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("bad node data for {0}")]
    BadNodeData(&'static str),
    #[error("bad checkpoint: {0}")]
    BadCheckpoint(String),
    #[error("hash or height is not on the node's current best chain")]
    NotOnBestChain,
    #[error("gRPC status: {0}")]
    Tonic(#[from] Status),
}

impl TransportError {
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Tonic(status) if !matches!(
                status.code(),
                Code::InvalidArgument
                    | Code::NotFound
                    | Code::AlreadyExists
                    | Code::PermissionDenied
                    | Code::FailedPrecondition
                    | Code::Unimplemented
                    | Code::Unauthenticated
            )
        )
    }
}
