use tokio::time::sleep;
use zcash_primitives::transaction::{Transaction, TxId};
use zebra_indexer_proto::lightwalletd::RawTransaction;

use super::{CanonicalBlockSource, TransportError, RETRY_PAUSE};

#[derive(Debug)]
pub enum SubmitOutcome {
    Accepted,
    Refused,
}

impl CanonicalBlockSource {
    pub async fn submit(&self, tx: &Transaction, label: &'static str) -> bool {
        loop {
            match self.send_transaction(tx).await {
                Ok(SubmitOutcome::Accepted) => {
                    tracing::info!(txid = %tx.txid(), what = label, "submitted");
                    return true;
                }
                Ok(SubmitOutcome::Refused) => {
                    tracing::error!(txid = %tx.txid(), what = label, "refused");
                    return false;
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        txid = %tx.txid(),
                        what = label,
                        "submission uncertain; retrying"
                    );
                    sleep(RETRY_PAUSE).await;
                }
            }
        }
    }

    pub async fn send_transaction(
        &self,
        tx: &Transaction,
    ) -> Result<SubmitOutcome, TransportError> {
        let mut tx_bytes = Vec::new();
        tx.write(&mut tx_bytes)
            .expect("serializing a completed transaction cannot fail");

        let Some(request) = RawTransaction::new(tx_bytes) else {
            tracing::error!(txid = %tx.txid(), "transaction exceeds Zebra's size limit");
            return Ok(SubmitOutcome::Refused);
        };
        let response = match self.lightwalletd.clone().send_transaction(request).await {
            Ok(response) => response.into_inner(),
            Err(status) => {
                let error = TransportError::from(status);
                return if error.is_retryable() {
                    Err(error)
                } else {
                    tracing::error!(%error, txid = %tx.txid(), "Zebra refused the transaction");
                    Ok(SubmitOutcome::Refused)
                };
            }
        };

        match response.result() {
            Ok(returned_txid) => match TxId::from_hex(returned_txid) {
                Some(txid) if txid == tx.txid() => Ok(SubmitOutcome::Accepted),
                _ => {
                    tracing::error!(
                        returned_txid,
                        txid = %tx.txid(),
                        "SendTransaction named a different transaction"
                    );
                    Ok(SubmitOutcome::Refused)
                }
            },
            Err((_, "transaction already exists in mempool")) => Ok(SubmitOutcome::Accepted),
            Err((code, message)) => {
                tracing::error!(code, message, txid = %tx.txid(), "Zebra refused the transaction");
                Ok(SubmitOutcome::Refused)
            }
        }
    }
}
