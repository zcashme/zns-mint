use transparent::keys::{IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope};
use zcash_protocol::consensus::{NetworkConstants, Parameters};

use crate::{REGISTRY_ACCOUNT, TREASURY_ACCOUNT};
use zip32::AccountId;

pub struct TreasuryFundingInfo {
    address: transparent::address::TransparentAddress,
    pubkey: secp256k1::PublicKey,
}

impl TreasuryFundingInfo {
    pub fn derive<P: Parameters>(network: &P, seed: &[u8; 32]) -> Self {
        let (address, pubkey) = {
            let privkey = treasury_account_key(network, seed);
            let account_pub = privkey.to_account_pubkey();
            let external_ivk = account_pub
                .derive_external_ivk()
                .expect("FATAL: Treasury IVK");
            let address = external_ivk.default_address().0;
            let pubkey = account_pub
                .derive_address_pubkey(
                    TransparentKeyScope::EXTERNAL,
                    NonHardenedChildIndex::from_index(0).expect("FATAL: index 0"),
                )
                .expect("FATAL: pubkey derivation");
            (address, pubkey)
        };
        Self { address, pubkey }
    }

    pub fn address(&self) -> &transparent::address::TransparentAddress {
        &self.address
    }

    pub fn pubkey(&self) -> secp256k1::PublicKey {
        self.pubkey
    }
}

pub struct AnchorMaterial {
    pub treasury_signing_key: secp256k1::SecretKey,
    pub treasury_orchard_fvk: orchard::keys::FullViewingKey,
    pub registry_orchard_fvk: orchard::keys::FullViewingKey,
}

impl Drop for AnchorMaterial {
    fn drop(&mut self) {
        self.treasury_signing_key.non_secure_erase();
    }
}

impl AnchorMaterial {
    pub fn derive<P: Parameters>(network: &P, seed: &[u8; 32]) -> Self {
        let treasury_signing_key = {
            let account = treasury_account_key(network, seed);
            account
                .derive_secret_key(
                    TransparentKeyScope::EXTERNAL,
                    NonHardenedChildIndex::from_index(0).expect("FATAL: index 0"),
                )
                .expect("FATAL: transparent key")
        };
        Self {
            treasury_signing_key,
            treasury_orchard_fvk: orchard_fvk(network, seed, TREASURY_ACCOUNT),
            registry_orchard_fvk: orchard_fvk(network, seed, REGISTRY_ACCOUNT),
        }
    }
}

fn treasury_account_key<P: Parameters>(
    network: &P,
    seed: &[u8; 32],
) -> transparent::keys::AccountPrivKey {
    transparent::keys::AccountPrivKey::from_seed(
        network,
        seed,
        AccountId::try_from(TREASURY_ACCOUNT).expect("FATAL: Treasury account id"),
    )
    .expect("FATAL: Treasury key derivation")
}

fn orchard_fvk<P: Parameters>(
    network: &P,
    seed: &[u8],
    account: u32,
) -> orchard::keys::FullViewingKey {
    let sk = orchard::keys::SpendingKey::from_zip32_seed(
        seed,
        network.coin_type(),
        AccountId::try_from(account).expect("FATAL: Orchard account id"),
    )
    .expect("FATAL: Orchard key derivation");
    (&sk).into()
}
