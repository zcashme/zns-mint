//! Treasury wallet view and Treasury policy for the mint: the vault
//! sweep, the challenge relay, the request queue, and refunds
//! of underpaid payments.
//!

pub mod pricing;

mod market;
mod otp;
mod refund;

pub use market::{transparent_payments, BuyOtp, Market, MarketRefusal};
pub use otp::{read_respond, OtpChallenge, OtpCode, OtpQueue, Respond, D_OTP, MAX_ATTEMPTS};
pub use refund::{RefundQueue, RefundRequest, CHALLENGE_FEE};

use std::convert::Infallible;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use thiserror::Error;
use zcash_client_backend::data_api::locking::LockedInputPolicy;
use zcash_client_backend::data_api::wallet::input_selection::{
    GreedyInputSelector, GreedyInputSelectorError, SpendPolicy,
};
use zcash_client_backend::data_api::wallet::{
    create_proposed_transactions, propose_send_max_transfer, propose_transfer, CreateErrT,
    ProposeTransferErrT,
};
use zcash_client_backend::data_api::{error, MaxSpendMode, WalletRead as _};
use zcash_client_backend::fees::zip317::SingleOutputChangeStrategy;
use zcash_client_backend::fees::{DustAction, DustOutputPolicy};
use zcash_client_backend::proposal::Proposal;
use zcash_client_backend::util::SystemClock;
use zcash_client_backend::wallet::{NoteId, OvkPolicy};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_primitives::transaction::fees::zip317::{
    FeeError, FeeRule, GRACE_ACTIONS, MARGINAL_FEE, P2PKH_STANDARD_INPUT_SIZE,
    P2PKH_STANDARD_OUTPUT_SIZE,
};
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::consensus::{BlockHeight, MainNetwork, NetworkType, Parameters, TestNetwork};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::{BalanceError, Zatoshis};
use zcash_protocol::ShieldedPool;
use zip321::{Payment, TransactionRequest};

use crate::note::request::Request;
use crate::note::{Action, Name};
use crate::wallet::{Wallet, CONFIRMATIONS};
use crate::zcash::CanonicalBlockSource;
use crate::{Network, TreasuryKeys, NETWORK, TREASURY_ACCOUNT};

type TreasuryProposalError = ProposeTransferErrT<
    Wallet<Network>,
    Infallible,
    GreedyInputSelector<Wallet<Network>>,
    SingleOutputChangeStrategy<FeeRule, Wallet<Network>>,
>;
type TreasuryBuildError =
    CreateErrT<Wallet<Network>, GreedyInputSelectorError, FeeRule, FeeError, NoteId>;
type TreasuryProposal = Proposal<FeeRule, NoteId>;

/// The marginal fee per logical action on every transaction the mint
/// builds. Zebra 7.0.0's mempool accepts it; its `getstandardfee` reports
/// it only from Mainnet height 3,590,000. Upstream's `MARGINAL_FEE` is
/// still 5,000, and stays the dust floor below.
const ACTION_FEE: Zatoshis = Zatoshis::const_from_u64(1_000);

/// ZIP 317 at `ACTION_FEE` per logical action.
pub fn fee_rule() -> FeeRule {
    FeeRule::non_standard(
        ACTION_FEE,
        GRACE_ACTIONS,
        P2PKH_STANDARD_INPUT_SIZE,
        P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .expect("upstream ZIP-317 sizes are nonzero")
}

/// Minimum Treasury Ironwood balance after boot sync (0.002 ZEC).
pub const MIN_TREASURY_BALANCE: u64 = 200_000;

/// Minimum vault payment for a sweep to fire (1 ZEC): a floor on what
/// actually moves, not on the balance behind it.
pub const SWEEP_MINIMUM: Zatoshis = Zatoshis::const_from_u64(100_000_000);

/// Amount retained as Treasury change after a sweep (0.01 ZEC): the
/// operating float that funds the next Name Note's fee.
pub const SWEEP_RESERVE: Zatoshis = Zatoshis::const_from_u64(1_000_000);

/// The relay sends no value — the memo is the message. The
/// transaction's ZIP-317 fee is calculated separately.
pub const CHALLENGE_RELAY_VALUE: Zatoshis = Zatoshis::ZERO;

/// The project vault's mainnet Unified Address.
const MAINNET_VAULT_ADDRESS: &str = "u1u0zxet96mm6chufy5y3mg5n93x69ht98js44rs4448xwcfk5l6xrx6zl34439vpup6fz040v4ensc3npx6jsk679e7kksdf7qv5mq53n";

/// The project vault's testnet Unified Address (also used on regtest).
const TESTNET_VAULT_ADDRESS: &str = "utest1v5p9lqxsshgrhdcj3gsg60vglxlkhwmhpvhtv3884pgwxktas9s95ws5qvypv4qyxadd5gjhzp4vczpd95flh307x42ssrynp9az3j4fyhz8knacwkzf8xk2f9726480ym2ntmv3ftk9z7gy5a8tarndrm0p992dx7gsczewsglqnpxg";

fn vault_address<P: Parameters>(network: &P) -> Address {
    match network.network_type() {
        NetworkType::Main => Address::decode(&MainNetwork, MAINNET_VAULT_ADDRESS),
        NetworkType::Test | NetworkType::Regtest => {
            Address::decode(&TestNetwork, TESTNET_VAULT_ADDRESS)
        }
    }
    .expect("FATAL: the configured vault Unified Address is invalid for its network")
}

/// A Treasury transaction was not built. Distinct from "nothing to do".
///
/// The upstream errors print with `Debug`: their `Display` requires a
/// `Display` note reference, and upstream's `NoteId` has none.
#[derive(Debug, Error)]
pub enum BuildFailure<ProposalError, TransactionError> {
    /// The sendable total overflowed the monetary range.
    #[error("sendable total is invalid: {0}")]
    Balance(#[source] BalanceError),
    /// The upstream wallet API rejected transaction proposal construction.
    #[error("proposal failed: {0:?}")]
    Proposal(ProposalError),
    /// The upstream wallet API rejected transaction construction or storage.
    #[error("transaction build failed: {0:?}")]
    Transaction(TransactionError),
}

/// Builds one refund: a Treasury payment of its amount to its recipient,
/// funded from Sapling or Ironwood, with change in Ironwood. The wallet owns
/// it from there, as it owns a sweep: one that expires unmined is kept, and
/// the next sweep moves the money. `Ok(None)` means the Treasury cannot fund it yet.
pub fn issue_refund(
    wallet: &mut Wallet<Network>,
    treasury_keys: &TreasuryKeys,
    sapling_prover: &LocalTxProver,
    refund: &RefundRequest,
) -> Result<Option<Transaction>, BuildFailure<TreasuryProposalError, TreasuryBuildError>> {
    let fee_rule = fee_rule();
    let to = Address::Unified(Box::new(refund.recipient().clone()));
    let payment = match refund.note() {
        Some(text) => {
            let memo =
                MemoBytes::from_bytes(text.as_bytes()).expect("a return sentence fits a memo");
            Payment::new(
                to.to_zcash_address(&NETWORK),
                Some(refund.amount()),
                Some(memo),
                None,
                None,
                vec![],
            )
            .expect("a shielded recipient can carry the return sentence")
        }
        None => Payment::without_memo(to.to_zcash_address(&NETWORK), refund.amount()),
    };
    let request =
        TransactionRequest::new(vec![payment]).expect("one payment is a valid ZIP 321 request");
    let proposal = match propose_transfer::<_, _, _, _, Infallible>(
        wallet,
        &NETWORK,
        TREASURY_ACCOUNT,
        &GreedyInputSelector::new(),
        &SingleOutputChangeStrategy::new(
            fee_rule.clone(),
            None,
            ShieldedPool::Ironwood,
            DustOutputPolicy::new(DustAction::Reject, Some(MARGINAL_FEE)),
        ),
        request,
        CONFIRMATIONS,
        &SpendPolicy::shielded_pools([ShieldedPool::Sapling, ShieldedPool::Ironwood]),
        None,
        None,
    ) {
        Ok(proposal) => proposal,
        Err(error::Error::InsufficientFunds { .. }) | Err(error::Error::ScanRequired) => {
            return Ok(None);
        }
        Err(error) => return Err(BuildFailure::Proposal(error)),
    };

    let spending_keys = treasury_keys.spending_keys();
    let txids = create_proposed_transactions::<_, _, GreedyInputSelectorError, _, FeeError, _>(
        wallet,
        &NETWORK,
        &SystemClock,
        &mut UnwrapErr(SysRng),
        sapling_prover,
        sapling_prover,
        &spending_keys,
        OvkPolicy::Sender,
        &proposal,
        None,
    )
    .map_err(BuildFailure::Transaction)?;

    tracing::info!(
        txid = %txids.first(),
        payment = %refund.payment(),
        name = %refund.name().as_str(),
        amount = refund.amount().into_u64(),
        "refund built"
    );

    // The build stored the tx and marked its inputs spent; a miss here is
    // the wallet contradicting itself, not a skip. Stop; restart rescans.
    Ok(Some(
        wallet
            .get_transaction(*txids.first())
            .expect("FATAL: refund lookup failed after build")
            .expect("FATAL: built refund tx missing from wallet"),
    ))
}

/// Pays the vault what send-max could deliver, less the float.
fn propose_vault_sweep(
    wallet: &mut Wallet<Network>,
    fee_rule: &FeeRule,
) -> Result<Option<TreasuryProposal>, BuildFailure<TreasuryProposalError, TreasuryBuildError>> {
    let vault = vault_address(&NETWORK);
    let sendable = match propose_send_max_transfer::<_, _, _, Infallible>(
        wallet,
        &NETWORK,
        TREASURY_ACCOUNT,
        &[ShieldedPool::Ironwood],
        fee_rule,
        vault.to_zcash_address(&NETWORK),
        None,
        MaxSpendMode::MaxSpendable,
        CONFIRMATIONS,
        &LockedInputPolicy::Exclude,
        None,
    ) {
        Ok(max) => max.steps().first().transaction_request().total(),
        Err(error::Error::InsufficientFunds { .. }) => return Ok(None),
        Err(error) => return Err(BuildFailure::Proposal(error)),
    };
    let sendable = sendable
        .map_err(BuildFailure::Balance)?
        .unwrap_or(Zatoshis::ZERO);

    let Some(payment) = (sendable - SWEEP_RESERVE).filter(|p| *p >= SWEEP_MINIMUM) else {
        tracing::debug!(
            sendable_zats = sendable.into_u64(),
            "vault sweep skipped: payment below the minimum"
        );
        return Ok(None);
    };

    let request = TransactionRequest::new(vec![Payment::without_memo(
        vault.to_zcash_address(&NETWORK),
        payment,
    )])
    .expect("one payment is a valid ZIP 321 request");
    propose_transfer::<_, _, _, _, Infallible>(
        wallet,
        &NETWORK,
        TREASURY_ACCOUNT,
        &GreedyInputSelector::new(),
        &SingleOutputChangeStrategy::new(
            fee_rule.clone(),
            None,
            ShieldedPool::Ironwood,
            DustOutputPolicy::new(DustAction::Reject, Some(MARGINAL_FEE)),
        ),
        request,
        CONFIRMATIONS,
        &SpendPolicy::shielded_pools([ShieldedPool::Ironwood]),
        None,
        None,
    )
    .map(Some)
    .map_err(BuildFailure::Proposal)
}

/// Builds the vault sweep. `Ok(None)` means nothing to move.
pub fn sweep_to_vault(
    wallet: &mut Wallet<Network>,
    treasury_keys: &TreasuryKeys,
    sapling_prover: &LocalTxProver,
) -> Result<Option<Transaction>, BuildFailure<TreasuryProposalError, TreasuryBuildError>> {
    let fee_rule = fee_rule();
    let Some(proposal) = propose_vault_sweep(wallet, &fee_rule)? else {
        return Ok(None);
    };

    let spending_keys = treasury_keys.spending_keys();
    let txids = create_proposed_transactions::<_, _, GreedyInputSelectorError, _, FeeError, _>(
        wallet,
        &NETWORK,
        &SystemClock,
        &mut UnwrapErr(SysRng),
        sapling_prover,
        sapling_prover,
        &spending_keys,
        OvkPolicy::Sender,
        &proposal,
        None,
    )
    .map_err(BuildFailure::Transaction)?;

    tracing::info!(txid = %txids.first(), "vault sweep built");

    // The build stored the tx and marked its inputs spent; a miss here is
    // the wallet contradicting itself, not a skip. Stop; restart rescans.
    Ok(Some(
        wallet
            .get_transaction(*txids.first())
            .expect("FATAL: vault sweep lookup failed after build")
            .expect("FATAL: built vault sweep tx missing from wallet"),
    ))
}

/// Builds and records a zero-value Treasury payment carrying an OTP memo.
/// Inputs and change are Ironwood when the recipient has an Orchard
/// receiver, otherwise Sapling.
fn challenge(
    wallet: &mut Wallet<Network>,
    treasury_keys: &TreasuryKeys,
    sapling_prover: &LocalTxProver,
    controller: &UnifiedAddress,
    memo: MemoBytes,
) -> Result<Transaction, BuildFailure<TreasuryProposalError, TreasuryBuildError>> {
    let fee_rule = fee_rule();
    let payment = Payment::new(
        Address::Unified(Box::new(controller.clone())).to_zcash_address(&NETWORK),
        Some(CHALLENGE_RELAY_VALUE),
        Some(memo),
        None,
        None,
        vec![],
    )
    .map_err(|error| BuildFailure::Proposal(error::Error::Payment(error)))?;
    let request =
        TransactionRequest::new(vec![payment]).expect("one payment is a valid ZIP 321 request");
    let proposal = propose_transfer::<_, _, _, _, Infallible>(
        wallet,
        &NETWORK,
        TREASURY_ACCOUNT,
        &GreedyInputSelector::new(),
        &SingleOutputChangeStrategy::new(
            fee_rule.clone(),
            None,
            if controller.has_orchard() {
                ShieldedPool::Ironwood
            } else {
                ShieldedPool::Sapling
            },
            DustOutputPolicy::new(DustAction::Reject, Some(MARGINAL_FEE)),
        ),
        request,
        CONFIRMATIONS,
        &SpendPolicy::shielded_pools([if controller.has_orchard() {
            ShieldedPool::Ironwood
        } else {
            ShieldedPool::Sapling
        }]),
        None,
        None,
    )
    .map_err(BuildFailure::Proposal)?;

    let spending_keys = treasury_keys.spending_keys();
    let txids = create_proposed_transactions::<
        Wallet<Network>,
        Network,
        GreedyInputSelectorError,
        FeeRule,
        FeeError,
        NoteId,
    >(
        wallet,
        &NETWORK,
        &SystemClock,
        &mut UnwrapErr(SysRng),
        sapling_prover,
        sapling_prover,
        &spending_keys,
        OvkPolicy::Sender,
        &proposal,
        None,
    )
    .map_err(BuildFailure::Transaction)?;

    Ok(wallet
        .get_transaction(*txids.first())
        .expect("FATAL: challenge transaction lookup failed")
        .expect("FATAL: challenge transaction was not recorded"))
}

/// Builds a payment carrying `memo` to `to` and submits it. Returns false
/// when the Treasury cannot fund it yet, or the node refuses it.
#[allow(clippy::too_many_arguments)]
pub async fn relay(
    wallet: &mut Wallet<Network>,
    treasury_keys: &TreasuryKeys,
    sapling_prover: &LocalTxProver,
    source: &CanonicalBlockSource,
    to: &UnifiedAddress,
    memo: MemoBytes,
    name: &Name,
    action: Action,
) -> bool {
    let transaction = match challenge(wallet, treasury_keys, sapling_prover, to, memo) {
        Ok(transaction) => transaction,
        Err(error) => {
            tracing::warn!(
                %error,
                name = %name.as_str(),
                action = action.as_str(),
                "OTP not built"
            );
            return false;
        }
    };
    if source.submit(&transaction, "otp").await {
        tracing::info!(
            txid = %transaction.txid(),
            name = %name.as_str(),
            action = action.as_str(),
            "OTP sent"
        );
        true
    } else {
        tracing::debug!(
            name = %name.as_str(),
            action = action.as_str(),
            "OTP rejected — deferred"
        );
        false
    }
}

// ---------------------------------------------------------------------------
// RequestQueue — Treasury requests decoded once, at block application
// ---------------------------------------------------------------------------

/// Treasury requests decoded once at block application: what each memo
/// said, what it paid, the block that carried it. Entries are queued at
/// block application and leave by decision (`resolved`) or by reorg
/// (`truncate_to`); nothing else removes them.
#[derive(Clone, Debug, Default)]
pub struct RequestQueue {
    requests: Vec<(TxId, Request, Zatoshis, BlockHeight)>,
}

impl RequestQueue {
    /// A recognized request, routed after block application. Admission
    /// records facts in transaction order; the deciding pass rules.
    pub fn record(&mut self, txid: TxId, request: Request, paid: Zatoshis, height: BlockHeight) {
        self.requests.push((txid, request, paid, height));
    }

    /// Every request pending decision, in queue order.
    pub fn pending(&self) -> Vec<(TxId, Request, Zatoshis, BlockHeight)> {
        self.requests.clone()
    }

    /// The name of every request pending decision, borrowed.
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.requests
            .iter()
            .map(|(_, request, _, _)| request.name())
    }

    /// The request is decided. The only removal besides reorg truncation.
    pub fn resolved(&mut self, txid: TxId) {
        self.requests.retain(|(queued, _, _, _)| *queued != txid);
    }

    /// Reorg: entries whose block was orphaned fall with it.
    pub fn truncate_to(&mut self, ancestor: BlockHeight) {
        self.requests
            .retain(|(_, _, _, height)| *height <= ancestor);
    }
}
