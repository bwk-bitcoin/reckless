//! An mr() account: a bwk `Account` over the policy's descriptor, its stores in the
//! plugin's storage, its SHRINCS keys issued by the plugin's own signers.

use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    str::FromStr,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use bitcoin::{
    bip32::{DerivationPath, Fingerprint},
    consensus::encode::serialize_hex,
    Address,
};
use bwk::{
    account::Account,
    bwk_coin::{Coin, CoinSource, CoinSpendInfo, CoinStatus},
    bwk_descriptor::{
        descriptor::Descriptor,
        spend::{spend_variants_with, Path as VariantPath, PathId},
        wallet::WalletDescriptorExt,
    },
    bwk_electrum::{
        electrum::{request::Request, response::Response},
        notification::{Notification, TxListenerNotif},
        raw_client::Client,
        url::{parse_electrum_url, ElectrumScheme},
    },
    bwk_sign::{miniscript::ShrincsPublicKey, shrincs_table::ShrincsIssuance},
    bwk_tx::{
        bwk_psbt::PsbtV2,
        mr::{MrInputs, MrSpend},
        ShrincsKeys,
    },
    config::Config,
    miniscript,
    persist::config_store::NoopConfigStore,
};
use bwk_bup::{Policy, TapPosition};

use crate::{
    ffi::{
        AccountConfig, AccountEvent, Balance, CoinRow, EventKind, Finalized, ReceiveAddress,
        ReviewPath, ShrincsRequest, Spend, StoreFile,
    },
    policy::review_policy,
    store::AccountFiles,
};

const ELECTRUM_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a lost connection counts toward giving up.
const LOSS_WINDOW: Duration = Duration::from_secs(60);
/// The losses within `LOSS_WINDOW` after which the connection stays down, as on the host.
const MAX_LOSSES: usize = 3;
/// How long after a loss the connection is started again, as on the host.
const RETRY_DELAY: Duration = Duration::from_secs(2);

pub struct MrAccount {
    inner: Result<Inner, String>,
}

struct Inner {
    account: Account,
    receiver: mpsc::Receiver<Notification>,
    files: AccountFiles,
    electrum: String,
    reconnect: Reconnect,
}

/// Starts the Electrum connection again when it drops on its own: bwk leaves that to its
/// consumer, and the host only does it for its own accounts.
#[derive(Default)]
struct Reconnect {
    losses: VecDeque<Instant>,
    retry_at: Option<Instant>,
    /// A restart is under way: its failure to connect is a loss too.
    restarting: bool,
}

impl Reconnect {
    fn connected(&mut self) {
        self.restarting = false;
    }

    /// Schedules a restart, unless one already is; returns whether the account gives up.
    fn lost(&mut self, now: Instant) -> bool {
        if self.retry_at.is_some() {
            return false;
        }
        self.restarting = false;
        self.losses
            .retain(|at| now.duration_since(*at) < LOSS_WINDOW);
        if self.losses.len() >= MAX_LOSSES {
            return true;
        }
        self.losses.push_back(now);
        self.retry_at = Some(now + RETRY_DELAY);
        false
    }

    /// Whether the scheduled restart is due, marking it under way.
    fn due(&mut self, now: Instant) -> bool {
        if self.retry_at.is_none_or(|at| now < at) {
            return false;
        }
        self.retry_at = None;
        self.restarting = true;
        true
    }
}

pub fn open_account(config: &AccountConfig, files: &[StoreFile]) -> Box<MrAccount> {
    Box::new(MrAccount {
        inner: open(config, files),
    })
}

fn open(config: &AccountConfig, files: &[StoreFile]) -> Result<Inner, String> {
    let (host, port, _) = parse_electrum_url(&config.electrum)?;
    let mut bwk_config = Config::new_from_descriptor(
        None,
        config.id.clone(),
        config.network.into(),
        &config.descriptor,
        PathBuf::new(),
        String::new(),
        None,
    )
    .map_err(|e| format!("invalid descriptor: {e}"))?;
    // The server is trusted for confirmations: the plugin keeps no header chain.
    bwk_config.scanner.header_scanner = false;
    if let (Some(host), Some(port)) = (host, port) {
        bwk_config.set_electrum_url(host);
        bwk_config.set_electrum_port(port.to_string());
    }
    let files = AccountFiles::load(files)?;
    let mut account = Account::try_with_backend_factory(
        bwk_config,
        Arc::new(files.clone()),
        Arc::new(NoopConfigStore::<Config>::new()),
        None,
    )
    .map_err(|e| format!("cannot open the account: {e}"))?;
    if account.shrincs_keys().is_none() {
        return Err("not an mr() account".into());
    }
    let receiver = account
        .receiver()
        .ok_or("the account's notifications are already taken")?;
    Ok(Inner {
        account,
        receiver,
        files,
        electrum: config.electrum.clone(),
        reconnect: Reconnect::default(),
    })
}

impl MrAccount {
    pub fn is_ok(&self) -> bool {
        self.inner.is_ok()
    }

    pub fn error(&self) -> String {
        self.inner.as_ref().err().cloned().unwrap_or_default()
    }

    /// The account's events since the last poll; a connection that dropped on its own is
    /// started again here.
    pub fn poll(&mut self) -> Vec<AccountEvent> {
        let Ok(inner) = &mut self.inner else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut give_up = false;
        let mut events = Vec::new();
        for notification in inner.receiver.try_iter() {
            match &notification {
                Notification::Electrum(TxListenerNotif::Connected(_)) => {
                    inner.reconnect.connected()
                }
                Notification::Electrum(TxListenerNotif::Disconnected) => {
                    give_up |= inner.reconnect.lost(now)
                }
                Notification::Electrum(TxListenerNotif::Error(_)) if inner.reconnect.restarting => {
                    give_up |= inner.reconnect.lost(now)
                }
                _ => {}
            }
            events.extend(to_event(notification));
        }
        if give_up {
            events.push(AccountEvent {
                kind: EventKind::Error,
                message: format!(
                    "the connection dropped {MAX_LOSSES} times within a minute, not reconnecting"
                ),
            });
        }
        if inner.reconnect.due(now) {
            inner.account.restart_electrum();
        }
        events
    }

    pub fn changed_files(&self) -> Vec<StoreFile> {
        match &self.inner {
            Ok(inner) => inner.files.take_dirty(),
            Err(_) => Vec::new(),
        }
    }

    pub fn balance(&self) -> Balance {
        let Ok(inner) = &self.inner else {
            return Balance {
                confirmed: 0,
                unconfirmed: 0,
            };
        };
        let state = inner.account.scanner().spendable_coins();
        Balance {
            confirmed: state.confirmed_balance,
            unconfirmed: state.unconfirmed_balance,
        }
    }

    pub fn coins(&self) -> Vec<CoinRow> {
        let Ok(inner) = &self.inner else {
            return Vec::new();
        };
        inner
            .account
            .scanner()
            .coins()
            .into_values()
            .map(|entry| CoinRow {
                outpoint: entry.coin.outpoint.to_string(),
                value: entry.coin.txout.value.to_sat(),
                height: entry
                    .coin
                    .height
                    .and_then(|height| u32::try_from(height).ok())
                    .unwrap_or(0),
                spent: matches!(entry.coin.status, CoinStatus::Spent),
            })
            .collect()
    }

    pub fn shrincs_requests(&self) -> Vec<ShrincsRequest> {
        let Ok(inner) = &self.inner else {
            return Vec::new();
        };
        inner
            .account
            .shrincs_issuances()
            .iter()
            .map(|issuance| ShrincsRequest {
                fingerprint: issuance.fingerprint.to_string(),
                path: issuance.path.to_string(),
                leg: issuance.leg,
                start: issuance.start,
                end: issuance.end,
            })
            .collect()
    }

    pub fn accept_shrincs_keys(&self, request: &ShrincsRequest, keys: &[String]) -> String {
        let Ok(inner) = &self.inner else {
            return self.error();
        };
        let accepted = issuance(request).and_then(|issuance| {
            let keys = keys
                .iter()
                .map(|key| {
                    let bytes: [u8; 48] = hex::decode(key)
                        .ok()
                        .and_then(|bytes| bytes.try_into().ok())
                        .ok_or_else(|| format!("invalid SHRINCS key {key}"))?;
                    Ok(ShrincsPublicKey::from_byte_array(bytes))
                })
                .collect::<Result<Vec<_>, String>>()?;
            inner
                .account
                .accept_shrincs_keys(&issuance, &keys)
                .map_err(|e| e.to_string())
        });
        accepted.err().unwrap_or_default()
    }

    pub fn new_receive_address(&mut self) -> ReceiveAddress {
        let failed = |error: String, keys_missing: bool| ReceiveAddress {
            is_ok: false,
            error,
            address: String::new(),
            path: String::new(),
            shrincs_keys: Vec::new(),
            keys_missing,
        };
        let inner = match &mut self.inner {
            Ok(inner) => inner,
            Err(e) => return failed(e.clone(), false),
        };
        let address = match inner.account.scanner_mut().new_recv_addr() {
            Ok(address) => address,
            Err(e) => return failed(e.to_string(), true),
        };
        let index = {
            let coins = inner.account.scanner().coin_store().lock();
            match coins {
                Ok(coins) => match coins.address_store().lock() {
                    Ok(addresses) => addresses.recv_tip(),
                    Err(e) => return failed(e.to_string(), false),
                },
                Err(e) => return failed(e.to_string(), false),
            }
        };
        match address_shrincs_keys(&inner.account, index) {
            Ok(shrincs_keys) => ReceiveAddress {
                is_ok: true,
                error: String::new(),
                address: address.to_string(),
                path: format!("0/{index}"),
                shrincs_keys,
                keys_missing: false,
            },
            Err(e) => failed(e, false),
        }
    }

    pub fn spend_paths(&self) -> Vec<ReviewPath> {
        match &self.inner {
            Ok(inner) => review_policy(&inner.account.descriptor().to_string()).paths,
            Err(_) => Vec::new(),
        }
    }

    pub fn prepare_spend(&self, address: &str, amount: u64, feerate: u64, path: i32) -> Spend {
        let failed = |error: String| Spend {
            is_ok: false,
            error,
            psbt: String::new(),
            fee: 0,
        };
        let Ok(inner) = &self.inner else {
            return failed(self.error());
        };
        match prepare(inner, address, amount, feerate, path) {
            Ok((psbt, fee)) => Spend {
                is_ok: true,
                error: String::new(),
                psbt,
                fee,
            },
            Err(e) => failed(e),
        }
    }

    pub fn finalize_and_broadcast(&self, psbt: &str) -> Finalized {
        let failed = |error: String, incomplete: bool| Finalized {
            is_ok: false,
            error,
            incomplete,
            txid: String::new(),
        };
        let Ok(inner) = &self.inner else {
            return failed(self.error(), false);
        };
        let mut v0 = match hex::decode(psbt)
            .map_err(|e| e.to_string())
            .and_then(|bytes| PsbtV2::deserialize(&bytes).map_err(|e| format!("{e:?}")))
            .and_then(|v2| v2.into_bitcoin_psbt().map_err(|e| format!("{e:?}")))
        {
            Ok(v0) => v0,
            Err(e) => return failed(format!("invalid signed PSBT: {e}"), false),
        };
        let tx = match inner.account.finalize(&mut v0) {
            Ok(tx) => tx,
            Err(e) => return failed(e.to_string(), true),
        };
        if let Err(e) = broadcast(&inner.electrum, &tx) {
            return failed(e, false);
        }
        inner.account.scanner().record_unconfirmed_spend(&tx);
        Finalized {
            is_ok: true,
            error: String::new(),
            incomplete: false,
            txid: tx.compute_txid().to_string(),
        }
    }

    pub fn close(&mut self) -> String {
        match &mut self.inner {
            Ok(inner) => {
                inner.account.stop_electrum();
                inner
                    .account
                    .try_persist()
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default()
            }
            Err(_) => String::new(),
        }
    }
}

fn to_event(notification: Notification) -> Option<AccountEvent> {
    let event = |kind, message: String| Some(AccountEvent { kind, message });
    match notification {
        Notification::CoinUpdate => event(EventKind::CoinsChanged, String::new()),
        Notification::ShrincsKeysNeeded { requests, .. } => {
            event(EventKind::KeysNeeded, requests.len().to_string())
        }
        Notification::Electrum(TxListenerNotif::Connected(server)) => {
            event(EventKind::Connected, server)
        }
        Notification::Electrum(TxListenerNotif::Disconnected) => {
            event(EventKind::Disconnected, String::new())
        }
        Notification::Electrum(TxListenerNotif::Error(e)) => event(EventKind::Error, e.to_string()),
        _ => None,
    }
}

pub fn issuance(request: &ShrincsRequest) -> Result<ShrincsIssuance, String> {
    let issuance = ShrincsIssuance {
        fingerprint: Fingerprint::from_str(&request.fingerprint)
            .map_err(|e| format!("invalid fingerprint {}: {e}", request.fingerprint))?,
        path: DerivationPath::from_str(&request.path)
            .map_err(|e| format!("invalid derivation path {}: {e}", request.path))?,
        leg: request.leg,
        start: request.start,
        end: request.end,
    };
    issuance.validate().map_err(|e| e.to_string())?;
    Ok(issuance)
}

/// The SHRINCS keys of receive address `index`, `[fingerprint/path]hex`.
fn address_shrincs_keys(account: &Account, index: u32) -> Result<Vec<String>, String> {
    let keys = account.shrincs_keys().ok_or("not an mr() account")?;
    let definite = account
        .descriptor()
        .as_miniscript()
        .ok_or("not a miniscript descriptor")?
        .single_paths()
        .map_err(|e| e.to_string())?
        .first()
        .ok_or("the descriptor has no receive path")?
        .derive_at_with(index, keys.as_ref())
        .map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for key in definite.iter_shrincs() {
        let path = key.origin.1.to_string();
        let entry = format!(
            "[{}/{}]{}",
            key.origin.0,
            path.trim_start_matches("m/"),
            hex::encode(key.key.to_byte_array())
        );
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn prepare(
    inner: &Inner,
    address: &str,
    amount: u64,
    feerate: u64,
    path: i32,
) -> Result<(String, u64), String> {
    let network = inner.account.scanner().network();
    let address = Address::from_str(address)
        .and_then(|address| address.require_network(network))
        .map_err(|e| format!("invalid address: {e}"))?;
    let mut builder = inner.account.tx_builder().feerate(feerate);
    if let Ok(path) = usize::try_from(path) {
        let keys = inner.account.shrincs_keys().ok_or("not an mr() account")?;
        let coins = inner.account.scanner().coin_source().spendable_coins();
        let ids = path_variants(&inner.account, &keys, &coins, path)?;
        builder = builder.mr_inputs(MrInputs::new(keys).spend(MrSpend::Variants(ids)));
    }
    builder.send_to(address, amount);
    let simulated = builder.simulate();
    if let Some(error) = simulated.error {
        return Err(error.to_string());
    }
    let fee = simulated.fees.map(|fee| fee.to_sat()).unwrap_or(0);
    let psbt = builder.generate().map_err(|e| e.to_string())?;
    let v2 = PsbtV2::from_bitcoin_psbt(psbt).map_err(|e| format!("{e:?}"))?;
    let bytes = v2.serialize().map_err(|e| format!("{e:?}"))?;
    Ok((hex::encode(bytes), fee))
}

/// The variants of the leaves of bwk-bup path `path`, read on the first mr() coin of
/// `coins`: a variant id names its leaf whatever coin it is read on.
fn path_variants(
    account: &Account,
    keys: &ShrincsKeys,
    coins: &[Coin],
    path: usize,
) -> Result<Vec<PathId>, String> {
    let descriptor = account.descriptor();
    let leaves = path_leaves(&descriptor, path)?;
    let (mr, keychain, index) = coins
        .iter()
        .find_map(|coin| match &coin.spend_info {
            CoinSpendInfo::Bip32 {
                coin_path: (keychain, index),
                descriptor: mr @ miniscript::Descriptor::Mr(_),
            } => Some((mr, u32::from(*keychain) as usize, *index)),
            _ => None,
        })
        .ok_or("no coin to spend")?;
    let ids: Vec<PathId> = spend_variants_with(mr, keychain, index, keys.as_ref())
        .map_err(|e| e.to_string())?
        .variants
        .into_iter()
        .map(|variant| variant.id)
        .filter(|id| matches!(id.path, VariantPath::Leaf(leaf) if leaves.contains(&leaf)))
        .collect();
    if ids.is_empty() {
        return Err(format!("path {path} has no leaf to spend"));
    }
    Ok(ids)
}

/// The leaf positions of bwk-bup path `path` of `descriptor`.
fn path_leaves(descriptor: &Descriptor, path: usize) -> Result<Vec<usize>, String> {
    let miniscript = descriptor
        .as_miniscript()
        .ok_or("not a miniscript descriptor")?;
    let policy = Policy::from_descriptor(miniscript).map_err(|e| e.to_string())?;
    match policy.paths().get(path).map(|path| path.position()) {
        Some(TapPosition::TapTree(leaves)) => Ok(leaves.iter().map(|leaf| leaf.0).collect()),
        Some(TapPosition::InternalKey) => Err("an mr() policy has no key path".into()),
        None => Err(format!("the policy has no path {path}")),
    }
}

fn broadcast(electrum: &str, tx: &bitcoin::Transaction) -> Result<(), String> {
    let (host, port, scheme) = parse_electrum_url(electrum)?;
    let (Some(host), Some(port)) = (host, port) else {
        return Err(format!("invalid Electrum server {electrum}"));
    };
    let ssl = matches!(scheme, ElectrumScheme::Ssl);
    let mut client = Client::new_ssl_maybe(&host, port, ssl);
    client
        .try_connect(Some(ELECTRUM_TIMEOUT))
        .map_err(|e| format!("cannot reach {electrum}: {e}"))?;
    let request = Request::tx_broadcast(serialize_hex(tx));
    client
        .try_send(&request)
        .map_err(|e| format!("cannot send to {electrum}: {e}"))?;
    let id = request.id;
    let index = HashMap::from([(id, request)]);
    let responses = client
        .recv(&index)
        .map_err(|e| format!("no answer from {electrum}: {e}"))?;
    for response in responses {
        match response {
            Response::TxBroadcast(answer) if answer.id == id => return Ok(()),
            Response::Error(e) if e.id == id => {
                return Err(format!(
                    "{electrum} refused the transaction: {}",
                    e.error.message
                ))
            }
            _ => {}
        }
    }
    Err(format!("unexpected answer from {electrum}"))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use crate::account::{Reconnect, LOSS_WINDOW, MAX_LOSSES, RETRY_DELAY};

    #[test]
    fn a_lost_connection_is_restarted_after_the_delay_once() {
        let mut reconnect = Reconnect::default();
        let start = Instant::now();
        assert!(!reconnect.lost(start));
        assert!(!reconnect.lost(start), "the same loss notified twice");
        assert!(!reconnect.due(start));
        assert!(reconnect.due(start + RETRY_DELAY));
        assert!(
            !reconnect.due(start + RETRY_DELAY),
            "a restart is started once"
        );
        assert!(reconnect.restarting);
        reconnect.connected();
        assert!(!reconnect.restarting);
        assert_eq!(reconnect.losses.len(), 1);
    }

    #[test]
    fn the_connection_stays_down_after_too_many_losses_within_the_window() {
        let mut reconnect = Reconnect::default();
        let mut now = Instant::now();
        for _ in 0..MAX_LOSSES {
            assert!(!reconnect.lost(now));
            now += RETRY_DELAY;
            assert!(reconnect.due(now));
        }
        assert!(reconnect.lost(now), "one loss too many");
        assert!(!reconnect.due(now + RETRY_DELAY));

        let later = now + LOSS_WINDOW + Duration::from_secs(1);
        assert!(!reconnect.lost(later), "old losses no longer count");
        assert!(reconnect.due(later + RETRY_DELAY));
    }
}
