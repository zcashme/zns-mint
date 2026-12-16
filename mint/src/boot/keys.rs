use std::marker::PhantomData;

use orchard::keys::{FullViewingKey, SpendAuthorizingKey, SpendingKey};
use secrecy::{ExposeSecret, Secret};
use zcash_address::unified;
use zcash_client_backend::data_api::wallet::SpendingKeys;
use zcash_keys::address::UnifiedAddress;
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey};
use zip32::AccountId;

use crate::{NETWORK, REGISTRY_ACCOUNT, TREASURY_ACCOUNT};

mod sealed {
    pub trait Sealed {}
}

pub trait MintAccount: sealed::Sealed {
    const ACCOUNT_ID: AccountId;
}

pub enum Treasury {}
pub enum Registry {}

impl sealed::Sealed for Treasury {}
impl MintAccount for Treasury {
    const ACCOUNT_ID: AccountId = TREASURY_ACCOUNT;
}

impl sealed::Sealed for Registry {}
impl MintAccount for Registry {
    const ACCOUNT_ID: AccountId = REGISTRY_ACCOUNT;
}

pub struct AccountKeys<A: MintAccount> {
    spending: UnifiedSpendingKey,
    orchard: SpendingKey,
    marker: PhantomData<fn() -> A>,
}

pub type TreasuryKeys = AccountKeys<Treasury>;
pub type RegistryKeys = AccountKeys<Registry>;

impl<A: MintAccount> AccountKeys<A> {
    fn derive(seed: &Secret<[u8; 32]>) -> Self {
        let usk = UnifiedSpendingKey::from_seed(&NETWORK, seed.expose_secret(), A::ACCOUNT_ID)
            .expect("FATAL: key derivation");
        let orchard = usk.orchard().expect("FATAL: key derivation").clone();
        Self {
            spending: usk,
            orchard,
            marker: PhantomData,
        }
    }

    pub(crate) fn fvk(&self) -> UnifiedFullViewingKey {
        self.spending.to_unified_full_viewing_key()
    }

    pub(crate) fn orchard_ask(&self) -> SpendAuthorizingKey {
        (&self.orchard).into()
    }

    pub(crate) fn orchard_fvk(&self) -> FullViewingKey {
        (&self.orchard).into()
    }
}

impl AccountKeys<Registry> {
    pub fn receives(&self, address: &unified::Address) -> bool {
        let Ok(address) = UnifiedAddress::try_from(address.clone()) else {
            return false;
        };
        let fvk = self.fvk();
        address.orchard().is_some_and(|orchard| {
            fvk.orchard()
                .is_some_and(|key| key.scope_for_address(orchard).is_some())
        }) || address.sapling().is_some_and(|sapling| {
            fvk.sapling()
                .is_some_and(|key| key.decrypt_diversifier(sapling).is_some())
        })
    }
}

impl AccountKeys<Treasury> {
    pub(crate) fn spending_keys(&self) -> SpendingKeys {
        SpendingKeys::new(self.spending.clone())
    }
}

pub struct MintKeys {
    pub treasury: TreasuryKeys,
    pub registry: RegistryKeys,
}

impl MintKeys {
    pub(super) fn derive(seed: &Secret<[u8; 32]>) -> Self {
        Self {
            treasury: TreasuryKeys::derive(seed),
            registry: RegistryKeys::derive(seed),
        }
    }
}
