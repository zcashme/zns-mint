use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::json;

use super::{
    mature_coinbase_zats, treasury_ua, wait_until_sees_coinbase, wait_until_shielded, Zallet,
};
use crate::Zebrad;

pub(crate) const PAYMENT_ZATS: u64 = 200_000_000;

const SYNC_TIMEOUT: Duration = Duration::from_secs(300);

pub struct User {
    pub zallet: Zallet,
    pub miner_address: String,
    pub ua: String,
}

impl User {
    pub const BUDGET_ZATS: u64 = 1_200_000_000;

    pub async fn fund(zebra: &mut Zebrad, mature_coinbases: u32) -> Result<Self> {
        if mature_coinbases == 0 {
            bail!("fund requires at least one mature coinbase");
        }

        let mut zallet = Zallet::init(zebra)?;
        zebra.restart_with_miner(&zallet.miner_address).await?;
        zebra
            .generate_blocks(super::COINBASE_MATURITY + mature_coinbases)
            .await?;
        let target = zebra.tip_height().await?;

        zallet.start_daemon().await?;
        zallet.wait_until_synced(target, SYNC_TIMEOUT).await?;
        let truth = mature_coinbase_zats(zebra, &zallet.miner_address).await?;
        wait_until_sees_coinbase(&zallet, truth, SYNC_TIMEOUT).await?;
        zallet.shield_coinbase().await?;
        zebra.generate_blocks(1).await?;
        let target = zebra.tip_height().await?;
        zallet.wait_until_synced(target, SYNC_TIMEOUT).await?;
        wait_until_shielded(&zallet, Self::BUDGET_ZATS, SYNC_TIMEOUT).await?;

        let ua = zallet.orchard_ua().await?;
        Ok(Self {
            miner_address: zallet.miner_address.clone(),
            ua,
            zallet,
        })
    }

    pub(crate) async fn pay_treasury(&self, memo: &str) -> Result<String> {
        self.pay_treasury_zats(memo, PAYMENT_ZATS).await
    }

    pub(crate) async fn pay_treasury_zats(&self, memo: &str, zats: u64) -> Result<String> {
        self.zallet.wait_until_synced(0, SYNC_TIMEOUT).await?;
        let memo_hex: String = memo.bytes().map(|b| format!("{b:02x}")).collect();
        let amount = format!("{}.{:08}", zats / 100_000_000, zats % 100_000_000);
        let recipients = json!([
            {
                "address": treasury_ua()?,
                "amount": amount,
                "memo": memo_hex,
            }
        ]);
        self.zallet
            .send_from_account("orchard", recipients, "FullPrivacy")
            .await
            .context("user pays treasury")
    }

    pub async fn fund_attached(zebra: &mut Zebrad, funder: &User, zats: u64) -> Result<Self> {
        let mut zallet = Zallet::init(zebra)?;
        zallet.start_daemon().await?;
        let mut target = zebra.tip_height().await?;
        zallet.wait_until_synced(target, SYNC_TIMEOUT).await?;
        let ua = zallet.orchard_ua().await?;
        let this = Self {
            miner_address: zallet.miner_address.clone(),
            ua,
            zallet,
        };
        funder.pay_ua(&this.ua, zats).await?;
        zebra.generate_blocks(1).await?;
        target = zebra.tip_height().await?;
        this.zallet.wait_until_synced(target, SYNC_TIMEOUT).await?;
        wait_until_shielded(&this.zallet, zats, SYNC_TIMEOUT).await?;
        Ok(this)
    }

    pub(crate) async fn pay_ua(&self, address: &str, zats: u64) -> Result<String> {
        self.zallet.wait_until_synced(0, SYNC_TIMEOUT).await?;
        let amount = format!("{}.{:08}", zats / 100_000_000, zats % 100_000_000);
        let recipients = json!([
            {
                "address": address,
                "amount": amount,
            }
        ]);
        self.zallet
            .send_from_account("orchard", recipients, "FullPrivacy")
            .await
            .context("user pays wallet")
    }
}
