use std::convert::Infallible;
use std::iter;

use orchard::bundle::BundleVersion;
use orchard::keys::Scope;
use orchard::note::{Note, Nullifier, RandomSeedBytes};
use orchard::tree::MerklePath;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use thiserror::Error;
use time::OffsetDateTime;
use transparent::builder::NoPqKeys;
use transparent::bundle::TxOut;
use zcash_address::unified::{self, Encoding as _};
use zcash_client_backend::data_api::locking::{LockFilter, LockedInputPolicy};
use zcash_client_backend::data_api::wallet::TargetHeight;
use zcash_client_backend::data_api::{
    InputSource as _, SentTransaction, TargetValue, WalletRead as _, WalletWrite as _,
};
use zcash_client_backend::fees::zip317::SingleOutputChangeStrategy;
use zcash_client_backend::fees::{
    orchard as orchard_fees, sapling as sapling_fees, ChangeError, ChangeStrategy as _,
    DustOutputPolicy,
};
use zcash_client_backend::util::Clock;
use zcash_client_backend::wallet::{NoteId, ReceivedNote};
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::builder::{self, BuildConfig, Builder, BundlePadding};
use zcash_primitives::transaction::fees::zip317::FeeError;
use zcash_primitives::transaction::{Transaction, TxId, TxVersion};
use zcash_proofs::prover::LocalTxProver;
use zcash_protocol::consensus::{BlockHeight, Parameters as _};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::{Zatoshis, COIN};
use zcash_protocol::ShieldedPool;

use super::{Expiry, Name, NameNote, Term};
use crate::wallet::{TreeError, Wallet, CONFIRMATIONS};
use crate::{treasury, MintKeys, Network, EXPLORER, NETWORK, REGISTRY_ACCOUNT, TREASURY_ACCOUNT};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    to: unified::Address,
    value: Zatoshis,
    memo: MemoBytes,
}

impl Confirmation {
    pub fn claimed(note: &NameNote, payment: TxId, paid: Zatoshis) -> Self {
        let name = note.name().as_str();
        let zats = paid.into_u64();
        let paid = if zats.is_multiple_of(COIN) {
            (zats / COIN).to_string()
        } else {
            format!("{}.{:08}", zats / COIN, zats % COIN)
                .trim_end_matches('0')
                .to_owned()
        };
        Self::new(
            note.ua(),
            Zatoshis::ZERO,
            note.name(),
            format!(
                "Thanks for claiming {name}.zec! Your name is registered {}.\n\n\
                 Your claim TxID: {payment}\n\
                 You paid: {paid} ZEC",
                registered(note),
            ),
        )
    }

    pub fn updated(
        note: &NameNote,
        controller: &unified::Address,
        term: Term,
        payment: TxId,
        paid: Zatoshis,
        value: Zatoshis,
    ) -> Self {
        let name = note.name().as_str();
        let address = note.ua().encode(&NETWORK.network_type());
        let short = format!("{}…{}", &address[..6], &address[address.len() - 4..]);
        let registered = registered(note);
        let zats = paid.into_u64();
        let paid = if zats.is_multiple_of(COIN) {
            (zats / COIN).to_string()
        } else {
            format!("{}.{:08}", zats / COIN, zats % COIN)
                .trim_end_matches('0')
                .to_owned()
        };
        let head = match (note.ua() != controller, term != Term::Existing) {
            (_, false) => format!(
                "Thanks for updating your address; {name}.zec now points to {short} \
                 and is registered {registered}.\n\n\
                 Your update TxID: {payment}"
            ),
            (false, true) => format!(
                "Thanks for renewing your name; {name}.zec is registered {registered}.\n\n\
                 Your renewal TxID: {payment}\n\
                 You paid: {paid} ZEC"
            ),
            (true, true) => format!(
                "Thanks for updating your address and renewing your name; {name}.zec now \
                 points to {short} and is registered {registered}.\n\n\
                 Your update TxID: {payment}\n\
                 You paid: {paid} ZEC"
            ),
        };
        Self::new(controller, value, note.name(), head)
    }

    pub fn released(
        note: &NameNote,
        controller: &unified::Address,
        payment: TxId,
        value: Zatoshis,
    ) -> Self {
        let name = note.name().as_str();
        Self::new(
            controller,
            value,
            note.name(),
            format!("Thanks for releasing {name}.zec.\n\nYour release TxID: {payment}"),
        )
    }

    pub fn listed(
        note: &NameNote,
        controller: &unified::Address,
        payment: TxId,
        value: Zatoshis,
    ) -> Self {
        let name = note.name().as_str();
        let zec = |zats: Zatoshis| {
            let zats = zats.into_u64();
            if zats.is_multiple_of(COIN) {
                (zats / COIN).to_string()
            } else {
                format!("{}.{:08}", zats / COIN, zats % COIN)
                    .trim_end_matches('0')
                    .to_owned()
            }
        };
        let price = match note {
            NameNote::List { price, .. } => format!(" at {} ZEC", zec(*price)),
            NameNote::Auction { terms, .. } => format!(
                ", starting at {} ZEC and falling to {} ZEC",
                zec(terms.start_price),
                zec(terms.min_price),
            ),
            NameNote::Claim { .. }
            | NameNote::Update { .. }
            | NameNote::Release { .. }
            | NameNote::Sale { .. }
            | NameNote::Delist { .. } => String::new(),
        };
        Self::new(
            controller,
            value,
            note.name(),
            format!(
                "Thanks for listing {name}.zec! Your name is for sale{price}.\n\n\
                 Your listing TxID: {payment}"
            ),
        )
    }

    pub fn delisted(
        note: &NameNote,
        controller: &unified::Address,
        payment: TxId,
        value: Zatoshis,
    ) -> Self {
        let name = note.name().as_str();
        Self::new(
            controller,
            value,
            note.name(),
            format!(
                "Thanks for delisting {name}.zec! Your name is no longer for sale.\n\n\
                 Your delisting TxID: {payment}"
            ),
        )
    }

    pub fn sold(note: &NameNote, request: TxId, price: Zatoshis) -> Self {
        let name = note.name().as_str();
        let zats = price.into_u64();
        let price = if zats.is_multiple_of(COIN) {
            (zats / COIN).to_string()
        } else {
            format!("{}.{:08}", zats / COIN, zats % COIN)
                .trim_end_matches('0')
                .to_owned()
        };
        Self::new(
            note.ua(),
            Zatoshis::ZERO,
            note.name(),
            format!(
                "Thanks for buying {name}.zec! Your name is registered {}.\n\n\
                 Your purchase TxID: {request}\n\
                 You paid: {price} ZEC",
                registered(note),
            ),
        )
    }

    pub fn expired(note: &NameNote) -> Self {
        let name = note.name().as_str();
        Self::new(
            note.ua(),
            Zatoshis::ZERO,
            note.name(),
            format!("{name}.zec has expired and is open for anyone to claim."),
        )
    }

    fn new(to: &unified::Address, value: Zatoshis, name: &Name, head: String) -> Self {
        let text = format!(
            "{head}\n\n{EXPLORER}?name={}\n\n\
             ZNS never asks for payment or codes in a memo you didn't request.",
            name.as_str(),
        );
        Self {
            to: to.clone(),
            value,
            memo: MemoBytes::from_bytes(text.as_bytes())
                .expect("a confirmation stays under 512 bytes because a name is at most 63 bytes"),
        }
    }
}

fn registered(note: &NameNote) -> String {
    match note.expires_at() {
        Some(Expiry::At(at)) => {
            let date = OffsetDateTime::from(at);
            let month = date.month().to_string();
            format!("until {} {} {}", date.day(), &month[..3], date.year())
        }
        _ => "forever".to_string(),
    }
}

#[derive(Debug, Error)]
pub enum PrepareError {
    #[error("authority note is not spendable")]
    AuthorityUnavailable,
    #[error("Treasury cannot cover the fee")]
    FeeUnfunded,
    #[error("owned note has no witness at the applied tip")]
    WitnessUnavailable,
    #[error("no Ironwood anchor at the applied tip")]
    AnchorUnavailable,
    #[error("note commitment tree error: {0}")]
    Tree(#[source] TreeError),
    #[error("Name Note fee and change failed: {0:?}")]
    Balance(ChangeError<FeeError, NoteId>),
    #[error("Name Note transaction build failed: {0}")]
    Builder(#[source] builder::Error<FeeError>),
}

#[allow(clippy::too_many_arguments)]
pub fn prepare(
    wallet: &mut Wallet<Network>,
    keys: &MintKeys,
    sapling_prover: &LocalTxProver,
    note: NameNote,
    confirmation: &Confirmation,
    authority_nf: Nullifier,
    tip: BlockHeight,
    target_height: BlockHeight,
) -> Result<(Transaction, Zatoshis), PrepareError> {
    let fee_rule = treasury::fee_rule();
    let authority = wallet
        .unspent_ironwood_note_by_nullifier(
            REGISTRY_ACCOUNT,
            authority_nf,
            TargetHeight::from(target_height),
        )
        .ok_or(PrepareError::AuthorityUnavailable)?;

    let excluded = [*authority.internal_note_id()];
    let strategy = SingleOutputChangeStrategy::<_, Wallet<Network>>::new(
        fee_rule.clone(),
        None,
        ShieldedPool::Ironwood,
        DustOutputPolicy::default(),
    );
    let change_receivers = strategy
        .fetch_wallet_meta(
            &NETWORK,
            wallet,
            TREASURY_ACCOUNT,
            TargetHeight::from(target_height),
            &excluded,
        )
        .expect("FATAL: the wallet holds the Treasury account");
    let zip318 = wallet.pool_migration_params(&NETWORK);
    let tx_version = TxVersion::suggested_for_height(&NETWORK, target_height);
    let outputs = match note.prev() {
        None => vec![Zatoshis::ZERO, Zatoshis::ZERO, confirmation.value],
        Some(_) => vec![Zatoshis::ZERO, confirmation.value],
    };

    let mut needed = confirmation.value;
    let (selected, balance) = loop {
        let single = wallet
            .select_single_spendable_note(
                TREASURY_ACCOUNT,
                needed,
                &[ShieldedPool::Ironwood],
                TargetHeight::from(target_height),
                CONFIRMATIONS,
                &excluded,
                LockFilter::Policy(&LockedInputPolicy::default()),
            )
            .expect("FATAL: the wallet holds the Treasury account")
            .take_ironwood();
        let selected = if single.is_empty() {
            wallet
                .select_spendable_notes(
                    TREASURY_ACCOUNT,
                    TargetValue::AtLeast(needed),
                    &[ShieldedPool::Ironwood],
                    TargetHeight::from(target_height),
                    CONFIRMATIONS,
                    &excluded,
                    LockFilter::Policy(&LockedInputPolicy::default()),
                )
                .expect("FATAL: the wallet holds the Treasury account")
                .take_ironwood()
        } else {
            single
        };
        let funding: Option<Zatoshis> = selected.iter().map(zatoshis).sum();
        if funding.is_none_or(|funding| funding < needed) {
            return Err(PrepareError::FeeUnfunded);
        }
        let inputs: Vec<_> = iter::once(authority.clone())
            .chain(selected.iter().cloned())
            .collect();
        match strategy.compute_balance(
            &NETWORK,
            TargetHeight::from(target_height),
            tx_version,
            tip,
            &zip318,
            &[] as &[Infallible],
            &[] as &[TxOut<Zatoshis>],
            &sapling_fees::EmptyBundleView,
            &orchard_fees::EmptyBundleView,
            &(BundleVersion::ironwood_v3(), &inputs[..], &outputs[..]),
            None,
            &change_receivers,
        ) {
            Ok(balance) => break (selected, balance),
            Err(ChangeError::InsufficientFunds { required, .. }) if required > needed => {
                needed = required;
            }
            Err(ChangeError::InsufficientFunds { .. } | ChangeError::DustInputs { .. }) => {
                return Err(PrepareError::FeeUnfunded);
            }
            Err(error) => return Err(PrepareError::Balance(error)),
        }
    };
    let transaction_fee = balance.fee_required();
    let [treasury_change] = balance.proposed_change() else {
        panic!("FATAL: a single-output change strategy proposes one Ironwood change output");
    };

    let mut fee_notes = Vec::new();
    for candidate in &selected {
        fee_notes.push((*candidate.note(), witness_at(wallet, candidate, tip)?));
    }

    let anchor = wallet
        .ironwood_anchor(tip)
        .map_err(PrepareError::Tree)?
        .ok_or(PrepareError::AnchorUnavailable)?;
    let authority_note = *authority.note();
    let authority_path = witness_at(wallet, &authority, tip)?;

    let registry_fvk = keys.registry.orchard_fvk();
    let treasury_fvk = keys.treasury.orchard_fvk();

    let mut builder = Builder::new(
        NETWORK,
        target_height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );

    builder
        .add_ironwood_spend::<FeeError>(registry_fvk.clone(), authority_note, authority_path)
        .map_err(PrepareError::Builder)?;

    for (note, path) in fee_notes {
        builder
            .add_ironwood_spend::<FeeError>(treasury_fvk.clone(), note, path)
            .map_err(PrepareError::Builder)?;
    }

    let memo =
        MemoBytes::from_bytes(&note.encode(&NETWORK)).expect("a Name Note memo is 512 bytes");
    builder
        .add_ironwood_output_with_rseed::<FeeError>(
            Some(registry_fvk.to_ovk(Scope::External)),
            registry_fvk.address_at(0u32, Scope::External),
            Zatoshis::ZERO,
            memo,
            RandomSeedBytes::from_bytes(note.rseed(&NETWORK)),
        )
        .map_err(PrepareError::Builder)?;

    if note.prev().is_none() {
        builder
            .add_ironwood_output::<FeeError>(
                Some(registry_fvk.to_ovk(Scope::External)),
                registry_fvk.address_at(0u32, Scope::External),
                Zatoshis::ZERO,
                MemoBytes::empty(),
            )
            .map_err(PrepareError::Builder)?;
    }

    let confirmed = UnifiedAddress::try_from(confirmation.to.clone())
        .expect("every request address has an Orchard receiver, and no live name lacks one");
    builder
        .add_ironwood_output::<FeeError>(
            Some(treasury_fvk.to_ovk(Scope::External)),
            *confirmed.orchard().expect(
                "every request address has an Orchard receiver, and no live name lacks one",
            ),
            confirmation.value,
            confirmation.memo.clone(),
        )
        .map_err(PrepareError::Builder)?;

    builder
        .add_ironwood_output::<FeeError>(
            Some(treasury_fvk.to_ovk(Scope::Internal)),
            treasury_fvk.address_at(0u32, Scope::Internal),
            treasury_change.value(),
            MemoBytes::empty(),
        )
        .map_err(PrepareError::Builder)?;

    let built = builder
        .build(
            &Default::default(),
            &NoPqKeys,
            &[],
            &[keys.treasury.orchard_ask(), keys.registry.orchard_ask()],
            UnwrapErr(SysRng),
            sapling_prover,
            sapling_prover,
            &fee_rule,
        )
        .map_err(PrepareError::Builder)?;
    Ok((built.transaction().clone(), transaction_fee))
}

pub fn record_sent(
    wallet: &mut Wallet<Network>,
    transaction: &Transaction,
    target_height: BlockHeight,
    transaction_fee: Zatoshis,
    clock: &impl Clock,
) {
    let sent = SentTransaction::new(
        transaction,
        clock.now().into(),
        TargetHeight::from(target_height),
        TREASURY_ACCOUNT,
        &[],
        transaction_fee,
        &[],
    );
    wallet
        .store_transactions_to_be_sent(&[sent])
        .expect("FATAL: wallet rejected a locally built transaction");
}

fn witness_at(
    wallet: &mut Wallet<Network>,
    note: &ReceivedNote<NoteId, Note>,
    tip: BlockHeight,
) -> Result<MerklePath, PrepareError> {
    let path = wallet
        .ironwood_witness(note.note_commitment_tree_position(), tip)
        .map_err(PrepareError::Tree)?
        .ok_or(PrepareError::WitnessUnavailable)?;
    Ok(MerklePath::from(path))
}

fn zatoshis(note: &ReceivedNote<NoteId, Note>) -> Zatoshis {
    Zatoshis::from_u64(note.note().value().inner())
        .expect("note values fit in the Zcash monetary range")
}
