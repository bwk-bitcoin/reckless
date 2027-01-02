//! MusigAccount: CXX surface over bwk::Account and saved transaction progress.

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    sync::{Arc, Mutex},
};

use bitcoin::{
    absolute::LockTime,
    bip32::Fingerprint,
    consensus::encode::{deserialize_hex, serialize_hex},
    taproot::TapLeafHash,
    OutPoint, ScriptBuf, Transaction, TxIn, TxOut,
};
use bwk::{
    account::{Account as BwkAccount, SpendLeaf, SpendPath},
    bwk_coin::{Coin, CoinStatus, KeyChain},
    bwk_descriptor::{
        descriptor::{Descriptor, DescriptorDerivator},
        wallet::WalletDescriptorExt,
    },
    bwk_electrum::{
        address_store::AddressEntry, label_store::LabelKey, open, scanner::ElectrumScanner,
        tx_store::TxEntry,
    },
    bwk_sign::miniscript,
    bwk_tx::{
        bwk_psbt::PsbtV2,
        recipient::{ChangeRecipientProvider, Recipient},
        transaction::Amount,
        tx_builder::TxBuilder,
    },
};
use bwk_sp::receiver::RecipientAddress;

use crate::{
    account::{
        broadcast_via_electrum, parse_outpoint, rust_txs, NotificationReceiver, Poll, PsbtResult,
        TemplateError,
    },
    account_backup::{self, AccountState, RestoredState},
    account_recovery::OpenError,
    account_storage::{AccountStorage, Factory},
    backup_state::{self, BackupPsbt},
    chain_view::{ChainView, ACCOUNT_DESCRIPTOR},
    config::{parse_electrum_url, Config},
    external_input::{keep_told, ExternalCoins},
    ffi::{
        AccountBackup, AccountLoadFailure, AccountTxids, AddressVerifyInfo, BackupBackend,
        BroadcastRecord, BroadcastReport, ChainChange, ChainReceive, CoinState, CraftOutcome,
        FundsSnapshot, LabelEditResult, LabelKind, LabelSnapshot, MusigAttemptSnapshot,
        MusigCoinLeaves, MusigCoinLock, MusigCoinLocks, MusigCoinPath, MusigDescriptorResult,
        MusigElectrumUrlResult, MusigExternalWallet, MusigFinalizeResult, MusigPathLock,
        MusigReceiveAddress, MusigRound, MusigRoundStatus, MusigSpendLeaf, MusigSpendLeaves,
        Network, Output, PsbtDraft, ReceiveAddress, ReceiveAddressResult, ReceiveKind,
        RustChainTip, RustCoin, RustTx, RustTxDetails, SavedPsbtAttemptState, SavedPsbtEntry,
        SavedPsbtImport, SavedPsbtList, SavedPsbtMutation, SavedPsbtRecord, SavedPsbtReset,
        SavedPsbtRestore, TransactionSimulation, TransactionTemplate, UnsignedPsbt,
    },
    keys::{
        bridge::musig_session_restart,
        psbt::{forget_signers, ordinary_signature_complete},
    },
    psbt_identity::PsbtIdentity,
    psbt_transfer::decode_psbt_text,
    saved_psbt::{
        self, apply_chain_state, frozen_entry, mutation_error, KnownTx, LockedStore, SavedPsbtStore,
    },
    services::{self, Undelivered, CHECK_RECEIVE_INDEX, FIRST_RECEIVE_INDEX, TAPROOT_KIND},
    shared_headers::HeaderLink,
    signing_wallets::{self, external_wallets},
    sp_psbts::{import_error, ANOTHER_TRANSACTION},
    sp_signing::recipient_of,
    spend_paths::{blocks_left, paths_of_tx},
    spending::{account_type, name_paths, spenders, with_spender},
    tx_details::{batch_result, details_result, edit_scanner_label, TxServer, TxSnapshot},
};

/// A spend path the coins do not have.
const PATH_UNAVAILABLE: &str = "Selected spend path is not available for these inputs";

/// A MuSig2 policy account, wrapping bwk::Account.
/// Always constructible; check is_ok() before use.
pub struct MusigAccount {
    inner: Option<MusigAccountInner>,
    error: String,
    failure: AccountLoadFailure,
    closed_saved_psbts: Option<Mutex<SavedPsbtStore>>,
    closed_name: Option<String>,
    pending_flush_error: String,
    /// The start() of the header link last closed.
    headers_start: u64,
    active: Mutex<Option<MusigAttemptSnapshot>>,
    /// What the blockchain backend plugin reports, the account syncing from it instead of
    /// its Electrum scanner while set. Outside `inner`: it outlives a backend reopen.
    chain: Mutex<Option<Result<ChainView, String>>>,
}

struct MusigAccountInner {
    account: BwkAccount,
    headers: HeaderLink,
    factory: Arc<Factory>,
    receiver: Option<NotificationReceiver>,
    config: Config,
    saved_psbts: Mutex<SavedPsbtStore>,
}

pub const MUSIG_PLUGIN_ID: &str = "musig";

const NOT_INITIALIZED: &str = "Account not initialized";

const NO_CHAIN_VIEW: &str = "The account does not sync from a blockchain backend plugin";

const CHAIN_BROADCAST_ONLY: &str =
    "The account syncs from a blockchain backend plugin: it broadcasts through it";

/// A receive address handed out on a chain view goes through the backend first.
const CHAIN_RECEIVE_ONLY: &str =
    "The account syncs from a blockchain backend plugin: its receive addresses are handed \
     out through it";

/// bwk's plain tx builder has no silent payment updater to derive such an output.
const SP_RECIPIENT_UNSUPPORTED: &str =
    "silent payment recipients are not supported by this account";

/// Open stored wallet state without starting network services.
pub fn new_musig_account_offline(config: &Config) -> Box<MusigAccount> {
    match MusigAccount::new_inner_connected(config.clone(), false, 0) {
        Ok(inner) => Box::new(MusigAccount {
            inner: Some(inner),
            error: String::new(),
            failure: AccountLoadFailure::None,
            closed_saved_psbts: None,
            closed_name: None,
            pending_flush_error: String::new(),
            headers_start: 0,
            active: Mutex::new(None),
            chain: Mutex::new(None),
        }),
        Err(error) => {
            log::error!("Failed to open account offline: {error}");
            Box::new(MusigAccount {
                inner: None,
                error: error.to_string(),
                failure: error.failure,
                closed_saved_psbts: None,
                closed_name: Some(config.account_name.clone()),
                pending_flush_error: String::new(),
                headers_start: 0,
                active: Mutex::new(None),
                chain: Mutex::new(None),
            })
        }
    }
}

pub fn new_musig_account(account_name: String) -> Box<MusigAccount> {
    let config = match Config::from_file(account_name) {
        Ok(c) => c,
        Err(e) => {
            let error = format!("failed to load config: {e}");
            log::error!("{error}");
            return Box::new(MusigAccount {
                inner: None,
                error,
                failure: AccountLoadFailure::Other,
                closed_saved_psbts: None,
                closed_name: None,
                pending_flush_error: String::new(),
                headers_start: 0,
                active: Mutex::new(None),
                chain: Mutex::new(None),
            });
        }
    };
    match MusigAccount::new_inner(config) {
        Ok(inner) => Box::new(MusigAccount {
            inner: Some(inner),
            error: String::new(),
            failure: AccountLoadFailure::None,
            closed_saved_psbts: None,
            closed_name: None,
            pending_flush_error: String::new(),
            headers_start: 0,
            active: Mutex::new(None),
            chain: Mutex::new(None),
        }),
        Err(e) => {
            let error = format!("Failed to create account: {e}");
            log::error!("{error}");
            Box::new(MusigAccount {
                inner: None,
                error,
                failure: e.failure,
                closed_saved_psbts: None,
                closed_name: None,
                pending_flush_error: String::new(),
                headers_start: 0,
                active: Mutex::new(None),
                chain: Mutex::new(None),
            })
        }
    }
}

pub fn validate_musig_descriptor(descriptor: String) -> MusigDescriptorResult {
    let error = |error: String| MusigDescriptorResult {
        is_ok: false,
        error,
        descriptor: String::new(),
    };
    match Descriptor::from_str(&descriptor) {
        Ok(parsed) if parsed.is_sp() => error("not a musig account descriptor".to_string()),
        Ok(parsed) => MusigDescriptorResult {
            is_ok: true,
            error: String::new(),
            descriptor: parsed.to_string(),
        },
        Err(e) => error(format!("invalid musig descriptor: {e}")),
    }
}

pub fn musig_descriptor_fingerprints(descriptor: String) -> Vec<String> {
    let parsed = match Descriptor::from_str(&descriptor) {
        Ok(parsed) => parsed,
        Err(e) => {
            log::error!("musig_descriptor_fingerprints: invalid descriptor: {e}");
            return vec![];
        }
    };
    let Some(miniscript) = parsed.as_miniscript() else {
        log::error!("musig_descriptor_fingerprints: not a musig account descriptor");
        return vec![];
    };
    miniscript
        .plain_keys()
        .iter()
        .filter_map(crate::keys::manager::descriptor_key_fingerprint)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|fingerprint| fingerprint.to_string())
        .collect()
}

pub fn musig_first_receive_address(descriptor: String, network: Network) -> MusigReceiveAddress {
    let error = |error: String| MusigReceiveAddress {
        is_ok: false,
        error,
        address: String::new(),
        descriptor: String::new(),
        path: String::new(),
    };
    let parsed = match Descriptor::from_str(&descriptor) {
        Ok(parsed) => parsed,
        Err(e) => return error(format!("invalid musig descriptor: {e}")),
    };
    let Some(miniscript) = parsed.as_miniscript() else {
        return error("not a musig account descriptor".to_string());
    };
    let derivator = match miniscript.spk_derivator(network.into()) {
        Ok(derivator) => derivator,
        Err(e) => return error(format!("cannot derive addresses: {e}")),
    };
    let info = verify_info(&parsed, KeyChain::Receive, CHECK_RECEIVE_INDEX);
    MusigReceiveAddress {
        is_ok: true,
        error: String::new(),
        address: derivator.receive_at(CHECK_RECEIVE_INDEX).to_string(),
        descriptor: info.descriptor,
        path: info.path,
    }
}

impl MusigAccount {
    fn new_inner(config: Config) -> Result<MusigAccountInner, OpenError> {
        Self::new_inner_connected(config, true, 0)
    }

    fn new_inner_connected(
        config: Config,
        connect: bool,
        headers_start: u64,
    ) -> Result<MusigAccountInner, OpenError> {
        let mut musig_config = config.to_musig_config()?;
        musig_config.scanner.set_stay_offline(!connect);
        let factory = Factory::open(&config)?;
        let config_store = factory.config_store();
        let mut headers =
            HeaderLink::open(&config, headers_start).map_err(open::Error::HeaderStore)?;
        if connect {
            headers.connect().map_err(open::Error::HeaderStore)?;
        }
        let mut account = BwkAccount::try_with_backend_factory(
            musig_config,
            factory.clone(),
            config_store,
            Some(headers.store()),
        )?;
        let receiver = account
            .receiver()
            .map(|receiver| NotificationReceiver::new(receiver, headers.connected()));
        let saved_psbts = Mutex::new(SavedPsbtStore::load_logical(
            AccountStorage::open(&config)?,
            factory.clone(),
        ));
        Ok(MusigAccountInner {
            account,
            headers,
            factory,
            receiver,
            config,
            saved_psbts,
        })
    }

    pub fn shutdown_backend(&mut self) -> String {
        let Some(mut old) = self.inner.take() else {
            let error = self
                .closed_saved_psbts
                .as_ref()
                .map(|store| store.lock().unwrap_or_else(|e| e.into_inner()).persist())
                .unwrap_or_default();
            return if self.pending_flush_error.is_empty() {
                error
            } else {
                self.pending_flush_error.clone()
            };
        };
        old.account.stop_electrum();
        old.headers.disconnect();
        let mut error = old
            .account
            .try_persist()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        let saved_error = old
            .saved_psbts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .persist();
        if error.is_empty() {
            error = saved_error;
        }
        old.factory.begin_shutdown();
        drop(old.account);
        if let Some(receiver) = old.receiver {
            while receiver.recv().is_some() {}
        }
        old.factory.wait_for_backends();
        if !self.pending_flush_error.is_empty() {
            self.pending_flush_error.clone()
        } else if error.is_empty() {
            old.factory.failure()
        } else {
            error
        }
    }

    /// Header workers can outlive account drop; drain the taken receiver before reopening.
    pub fn close_backend(&mut self) {
        if let Some(mut old) = self.inner.take() {
            self.closed_name = Some(old.config.account_name);
            old.account.stop_electrum();
            old.headers.disconnect();
            self.headers_start = old.headers.start();
            if let Err(error) = old.account.try_persist() {
                self.pending_flush_error = error.to_string();
            }
            let saved_error = old
                .saved_psbts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .persist();
            if self.pending_flush_error.is_empty() {
                self.pending_flush_error = saved_error;
            }
            self.closed_saved_psbts = Some(old.saved_psbts);
            old.factory.begin_shutdown();
            drop(old.account);
            if let Some(receiver) = old.receiver {
                while receiver.recv().is_some() {}
            }
            old.factory.wait_for_backends();
            if self.pending_flush_error.is_empty() {
                self.pending_flush_error = old.factory.failure();
            }
        }
    }

    pub(crate) fn endpoint_account_name(&self) -> Option<&str> {
        self.inner
            .as_ref()
            .map(|inner| inner.config.account_name.as_str())
            .or(self.closed_name.as_deref())
    }

    /// Called after workers and the old notification receiver have drained.
    pub fn reopen_backend(&mut self, connect_electrum: bool) -> crate::ffi::EndpointResult {
        self.close_backend();
        if !self.pending_flush_error.is_empty() {
            return crate::ffi::EndpointResult {
                kind: crate::ffi::BackendErrorKind::Storage,
                error: self.pending_flush_error.clone(),
                ..Default::default()
            };
        }
        let mut failure_kind = crate::ffi::BackendErrorKind::Other;
        let result = (|| -> Result<_, OpenError> {
            let name = self
                .closed_name
                .clone()
                .ok_or_else(|| String::from(NOT_INITIALIZED))?;
            failure_kind = crate::ffi::BackendErrorKind::Storage;
            let config = Config::from_file(name).map_err(|e| e.to_string())?;
            failure_kind = crate::ffi::BackendErrorKind::InvalidInput;
            config.to_musig_config()?;
            failure_kind = crate::ffi::BackendErrorKind::Other;
            let usable = matches!(parse_electrum_url(&config.electrum_url), (Some(_), Some(_)));
            let mut connection_error = None;
            let mut inner = match Self::new_inner_connected(
                config.clone(),
                connect_electrum && usable,
                self.headers_start,
            ) {
                Ok(inner) => inner,
                Err(error) if connect_electrum && usable => {
                    connection_error =
                        Some(format!("Cannot connect; backend reopened offline: {error}"));
                    Self::new_inner_connected(config.clone(), false, self.headers_start)?
                }
                Err(error) => return Err(error),
            };
            // A startup failure has no cached store; use the freshly loaded state.
            inner.saved_psbts = self.closed_saved_psbts.take().unwrap_or(inner.saved_psbts);
            inner
                .saved_psbts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .bind_factory(inner.factory.clone());
            self.inner = Some(inner);
            self.closed_name = None;
            self.error.clear();
            Ok(crate::ffi::EndpointResult {
                connection_pending: connect_electrum && usable && connection_error.is_none(),
                kind: if connection_error.is_some() || (connect_electrum && !usable) {
                    crate::ffi::BackendErrorKind::Electrum
                } else {
                    crate::ffi::BackendErrorKind::None
                },
                is_ok: (!connect_electrum || usable) && connection_error.is_none(),
                saved: false,
                url: config.electrum_url,
                verify_certificate: config.verify_certificate,
                error: if connect_electrum && !usable {
                    "No usable saved Electrum endpoint".into()
                } else {
                    connection_error.unwrap_or_default()
                },
            })
        })();
        match result {
            Ok(result) => result,
            Err(error) => {
                log::error!("reopen_backend: {error}");
                self.failure = error.failure;
                let error = String::from(error);
                self.error = error.clone();
                crate::ffi::EndpointResult {
                    kind: failure_kind,
                    error,
                    ..crate::ffi::EndpointResult::default()
                }
            }
        }
    }

    pub fn is_ok(&self) -> bool {
        self.inner.is_some()
    }

    /// Why the account did not open.
    pub fn load_failure(&self) -> AccountLoadFailure {
        match &self.inner {
            Some(_) => AccountLoadFailure::None,
            None => self.failure,
        }
    }

    pub fn get_error(&self) -> String {
        if self.pending_flush_error.is_empty() {
            self.error.clone()
        } else {
            self.pending_flush_error.clone()
        }
    }

    pub fn name(&self) -> String {
        match &self.inner {
            Some(inner) => inner.config.account_name.clone(),
            None => String::new(),
        }
    }

    /// The account's network, Regtest when it failed to load: check `is_ok()` first.
    pub fn network(&self) -> Network {
        match &self.inner {
            Some(inner) => inner.config.network,
            None => Network::Regtest,
        }
    }

    pub fn descriptor(&self) -> String {
        match &self.inner {
            Some(inner) => inner.account.descriptor().to_string(),
            None => String::new(),
        }
    }

    pub fn cosigner_fingerprints(&self) -> Vec<String> {
        musig_descriptor_fingerprints(self.descriptor())
    }

    /// Reload the Electrum endpoint from the config file and start the listener.
    /// False, and nothing started, when the url is empty or does not parse.
    pub fn start_electrum(&mut self) -> bool {
        let Some(inner) = &mut self.inner else {
            return false;
        };
        let config = match Config::from_file(inner.config.account_name.clone()) {
            Ok(c) => c,
            Err(e) => {
                log::error!("start_electrum: failed to load config: {e}");
                return false;
            }
        };
        let (Some(host), Some(port)) = parse_electrum_url(&config.electrum_url) else {
            log::error!("start_electrum: no usable electrum url, staying offline");
            inner.config = config;
            return false;
        };
        let endpoint = inner.account.scanner().config().endpoint();
        if endpoint.server() != Some((host.as_str(), port))
            || endpoint.certificate_check()
                != crate::config::certificate_check(config.verify_certificate)
        {
            log::error!("start_electrum: endpoint changed, reopen the backend first");
            return false;
        }
        if let Err(e) = inner.headers.connect() {
            log::error!("start_electrum: {e}");
            return false;
        }
        inner.account.start_electrum();
        true
    }

    pub fn stop_electrum(&mut self) {
        if let Some(inner) = &mut self.inner {
            inner.account.stop_electrum();
            inner.headers.disconnect();
        }
    }

    pub fn electrum_url(&self) -> String {
        match &self.inner {
            Some(inner) => inner.config.electrum_url.clone(),
            None => String::new(),
        }
    }

    /// Whether the Electrum server's TLS certificate is checked, true when the account
    /// did not load.
    pub fn verify_certificate(&self) -> bool {
        self.inner
            .as_ref()
            .is_none_or(|inner| inner.config.verify_certificate)
    }

    /// Save only. The controller closes/reopens the backend before connecting.
    pub fn set_electrum_url(&mut self, url: String) -> MusigElectrumUrlResult {
        let Some(inner) = &mut self.inner else {
            return MusigElectrumUrlResult {
                saved: false,
                started: false,
            };
        };
        let mut config = inner.config.clone();
        config.set_electrum_url(url);
        if let Err(e) = config.write_file() {
            log::error!("set_electrum_url: {e}");
            return MusigElectrumUrlResult {
                saved: false,
                started: false,
            };
        }
        inner.config = config;
        self.stop_electrum();
        MusigElectrumUrlResult {
            saved: true,
            started: false,
        }
    }

    /// Try to receive a notification (non-blocking).
    pub fn try_recv(&mut self) -> Box<Poll> {
        let Some(inner) = &mut self.inner else {
            return Box::new(Poll::err(NOT_INITIALIZED));
        };
        let Some(receiver) = &inner.receiver else {
            return Box::new(Poll::err("No notification receiver"));
        };
        receiver.try_recv()
    }

    /// Take ownership of the notification receiver for use in a dedicated thread.
    /// Can only be called once; subsequent calls return a disconnected receiver.
    pub fn take_receiver(&mut self) -> Box<NotificationReceiver> {
        let Some(inner) = self.inner.as_mut() else {
            log::error!("take_receiver: {NOT_INITIALIZED}");
            return Box::new(NotificationReceiver::disconnected());
        };
        let Some(receiver) = inner.receiver.take() else {
            log::error!("take_receiver: Notification receiver already taken");
            return Box::new(NotificationReceiver::disconnected());
        };
        Box::new(receiver)
    }

    pub fn balance(&self) -> u64 {
        match &self.inner {
            Some(inner) => inner.account.scanner().balance().0,
            None => 0,
        }
    }

    /// Empty on a chain view: such an address goes through next_chain_receive().
    pub fn new_addr(&mut self) -> String {
        if !matches!(self.chain_view(), Ok(None)) {
            log::error!("new_addr: {CHAIN_RECEIVE_ONLY}");
            return String::new();
        }
        let Some(inner) = &self.inner else {
            return String::new();
        };
        services::next_receive_address(inner.account.scanner()).unwrap_or_else(|error| {
            log::error!("new_addr: {error}");
            String::new()
        })
    }

    /// Every coin of the account, spent ones included.
    pub fn coins(&self) -> Vec<RustCoin> {
        let Some(inner) = &self.inner else {
            return vec![];
        };
        let scanner = inner.account.scanner();
        let history = scanner.tx_history();
        let labels = scanner.label_store();
        let network = inner.config.network.into();
        scanner
            .coins()
            .into_values()
            .map(|entry| RustCoin {
                outpoint: entry.outpoint_str(),
                value: entry.amount_sat(),
                height: entry.height().unwrap_or(0) as u32,
                timestamp: history
                    .iter()
                    .find(|tx| tx.txid() == entry.outpoint().txid)
                    .and_then(|tx| tx.timestamp())
                    .unwrap_or(0),
                label: entry
                    .coin
                    .label
                    .clone()
                    .or_else(|| {
                        let script = &entry.coin.txout.script_pubkey;
                        services::address_label(labels, script, network)
                    })
                    .unwrap_or_default(),
                spent: matches!(entry.status(), CoinStatus::Spent | CoinStatus::BeingSpend),
                account_type: account_type(&entry.coin).to_string(),
            })
            .collect()
    }

    pub fn spending_coins(&self) -> crate::ffi::SpendCoinsResult {
        let Some(inner) = &self.inner else {
            return Err(NOT_INITIALIZED.to_string()).into();
        };
        self.export_spending_coins(inner)
            .map(|mut export| {
                // A path without its name still spends.
                if let Err(e) = name_paths(&mut export.coins, &inner.config.path_names) {
                    log::warn!("spending_coins: spend paths not named: {e}");
                }
                export
            })
            .into()
    }

    fn export_spending_coins(
        &self,
        inner: &MusigAccountInner,
    ) -> Result<crate::spending::SpendCoins, String> {
        if let Some(chain) = self.chain_view()? {
            return chain_spending_coins(&chain, inner.config.network);
        }
        let scanner = inner.account.scanner();
        let entries = scanner.coins();
        let history = scanner.tx_history();
        let spenders = spenders(&history);
        let snapshot = inner.account.header_store().and_then(|headers| {
            headers.chain_snapshot(crate::spending::funding_heights(
                entries.values().map(|entry| &entry.coin),
                &history,
            ))
        });
        entries
            .values()
            .map(|entry| {
                let funding = crate::spending::Funding::new(
                    snapshot.as_ref(),
                    crate::spending::funding_tx(&entry.coin, &history),
                );
                let spender = spenders.get(&entry.coin.outpoint).map(ToString::to_string);
                crate::spending::descriptor_coin(&entry.coin, inner.config.network, &funding)
                    .map(|coin| with_spender(coin, spender))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|coins| crate::spending::SpendCoins {
                coins,
                tip: snapshot.as_ref().map(RustChainTip::from),
            })
    }

    pub fn spendable_coins(&self) -> CoinState {
        if let Ok(Some(chain)) = self.chain_view() {
            return chain.coin_state();
        }
        match &self.inner {
            Some(inner) => {
                let state = inner.account.scanner().spendable_coins();
                CoinState {
                    confirmed_count: state.confirmed_coins as u64,
                    confirmed_balance: state.confirmed_balance,
                    // A coin reported in a block but not proven yet counts as unconfirmed.
                    unconfirmed_count: (state.unconfirmed_coins + state.unverified_coins) as u64,
                    unconfirmed_balance: state.unconfirmed_balance + state.unverified_balance,
                }
            }
            None => CoinState {
                confirmed_count: 0,
                confirmed_balance: 0,
                unconfirmed_count: 0,
                unconfirmed_balance: 0,
            },
        }
    }

    pub fn update_coin_label(
        &self,
        outpoint: String,
        label: String,
    ) -> crate::ffi::LabelEditResult {
        self.set_label(LabelKind::Outpoint, outpoint, label)
    }

    /// Payment history, newest first.
    pub fn payment_history(&self) -> Vec<RustTx> {
        match self.tx_snapshot() {
            Ok(snapshot) => wallet_history(snapshot.history),
            Err(error) => {
                log::error!("payment_history: {error}");
                Vec::new()
            }
        }
    }

    pub fn tx_details(&self, txid: &str, allow_network: bool) -> RustTxDetails {
        details_result(self.tx_snapshot().and_then(|snapshot| {
            let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
            let mut details = snapshot.details(
                txid,
                &inner.config.electrum_url,
                inner.config.verify_certificate,
                allow_network,
            )?;
            crate::tx_details::apply_scanner_labels(&mut details, inner.account.scanner())?;
            Ok(details)
        }))
    }

    pub fn transactions(&self, txids: Vec<String>, allow_network: bool) -> Vec<RustTxDetails> {
        let details = self.tx_snapshot().and_then(|snapshot| {
            let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
            let server = allow_network.then(|| {
                TxServer::new(&inner.config.electrum_url, inner.config.verify_certificate)
            });
            let scanner = inner.account.scanner();
            let related = scanner.tx_history().iter().map(TxEntry::txid).collect();
            Ok(snapshot
                .transactions(&txids, &related, server, &inner.factory)
                .into_iter()
                .map(|details| {
                    let mut details = details?;
                    crate::tx_details::apply_scanner_labels(&mut details, scanner)?;
                    Ok(details)
                })
                .collect())
        });
        batch_result(details, txids.len())
    }

    pub fn transaction_ids(&self) -> AccountTxids {
        self.inner
            .as_ref()
            .map(|inner| {
                let history = inner.account.scanner().tx_history();
                history.iter().map(TxEntry::txid).collect()
            })
            .ok_or_else(|| NOT_INITIALIZED.to_string())
            .into()
    }

    fn tx_snapshot(&self) -> Result<TxSnapshot, String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let mut snapshot = TxSnapshot::new(
            inner.config.network.into(),
            rust_txs(inner.account.scanner().payment_history()),
            None,
        );
        // Clone the saved state, then release its lock before any network lookup.
        let records = self.saved_store()?.records().to_vec();
        for record in records {
            let psbt = decode_psbt(&record.original_psbt_v2_hex)?;
            for (input, funding) in psbt.unsigned_tx.input.iter().zip(psbt.iter_funding_utxos()) {
                let funding = funding.map_err(|e| format!("Invalid saved funding output: {e}"))?;
                snapshot
                    .prevouts
                    .insert(input.previous_output, funding.clone());
            }
            if !record.finalized_tx_hex.is_empty() {
                let tx: bitcoin::Transaction =
                    deserialize_hex(&record.finalized_tx_hex).map_err(|e| e.to_string())?;
                if !snapshot
                    .history
                    .iter()
                    .any(|summary| summary.txid == tx.compute_txid().to_string())
                {
                    snapshot.history.push(RustTx {
                        txid: tx.compute_txid().to_string(),
                        label: record.label,
                        status: if record.broadcast {
                            "broadcast"
                        } else {
                            "finalized"
                        }
                        .into(),
                        ..RustTx::default()
                    });
                }
                snapshot.transactions.insert(tx.compute_txid(), tx);
            }
        }
        snapshot.add_scanner(inner.account.scanner());
        snapshot.update_history_fees();
        Ok(snapshot)
    }

    pub fn update_tx_label(&self, txid: String, label: String) -> crate::ffi::LabelEditResult {
        self.set_label(LabelKind::Transaction, txid, label)
    }

    /// Descriptor and derivation path to verify `address` on a signing device. Empty
    /// when `address` is none of the account's.
    pub fn address_verify_info(&self, address: &str) -> AddressVerifyInfo {
        let Some(inner) = &self.inner else {
            return AddressVerifyInfo {
                descriptor: String::new(),
                path: String::new(),
            };
        };
        for entry in inner.account.scanner().address_entries() {
            if entry.address.clone().assume_checked().to_string() != address {
                continue;
            }
            return verify_info(&inner.account.descriptor(), entry.account, entry.index);
        }
        AddressVerifyInfo {
            descriptor: String::new(),
            path: String::new(),
        }
    }

    /// Build a configured TxBuilder from a TransactionTemplate.
    fn build_tx_builder(
        inner: &MusigAccountInner,
        chain: Option<&ChainView>,
        tx_template: &TransactionTemplate,
        externals: &ExternalCoins,
        builder: TxBuilder,
    ) -> Result<TxBuilder, TemplateError> {
        let network: bitcoin::Network = inner.config.network.into();
        let mut max_addr = None;
        let mut output_total: u64 = 0;
        let mut recipients: Vec<(bitcoin::Address, u64)> = Vec::new();

        for output in &tx_template.outputs {
            let address = parse_recipient(&output.address, network)?;
            if output.max {
                if max_addr.is_some() {
                    return Err(TemplateError::MultipleMax);
                }
                max_addr = Some(address);
            } else {
                output_total += output.amount;
                recipients.push((address, output.amount));
            }
        }

        let feerate_msats_vb =
            crate::account::fee_rate_msats(tx_template.fee_rate, tx_template.fee)?;
        let mut builder = builder;
        if tx_template.fee > 0 {
            builder = builder.fee(tx_template.fee);
        } else {
            builder = builder.feerate(feerate_msats_vb);
        }

        let mut output_weights = Vec::new();
        for (address, amount) in recipients {
            let output = TxOut {
                value: bitcoin::Amount::from_sat(amount),
                script_pubkey: address.script_pubkey(),
            };
            output_weights.push(output.weight().to_wu());
            builder.send_to(address, amount);
        }
        let has_max = max_addr.is_some();
        if let Some(address) = max_addr {
            builder.add_output(Recipient {
                address: address.as_unchecked().clone(),
                amount: Amount::Max(None),
                label: None,
                origin: None,
                descriptor: None,
            });
        }

        if !tx_template.input_outpoints.is_empty() {
            for coin in Self::template_inputs(inner, chain, tx_template)? {
                builder.add_input(coin);
            }
        } else if has_max {
            builder.drain_inputs();
        } else {
            let target =
                externals.own_target(tx_template, output_total, &output_weights, feerate_msats_vb);
            let coins = builder.select_coins(target, feerate_msats_vb);
            if coins.is_empty() {
                return Err(TemplateError::InsufficientFunds);
            }
            for coin in coins {
                builder.add_input(coin);
            }
        }
        for coin in externals.coins() {
            builder.add_input(coin);
        }

        Ok(builder)
    }

    fn external_coins(
        inner: &MusigAccountInner,
        chain: Option<&ChainView>,
        tx_template: &TransactionTemplate,
    ) -> Result<ExternalCoins, String> {
        ExternalCoins::read(tx_template, |outpoint| match chain {
            Some(chain) => chain.coin(outpoint).is_some(),
            None => inner.account.scanner().get_coin(outpoint).is_some(),
        })
    }

    /// The coins `tx_template` names as its inputs, from `chain` when the account syncs from
    /// a blockchain backend plugin, else from the scanner. Refused unless each can be spent.
    fn template_inputs(
        inner: &MusigAccountInner,
        chain: Option<&ChainView>,
        tx_template: &TransactionTemplate,
    ) -> Result<Vec<bwk::bwk_coin::Coin>, TemplateError> {
        if let Some(chain) = chain {
            return tx_template
                .input_outpoints
                .iter()
                .map(|outpoint| chain_input(chain, outpoint))
                .collect();
        }
        let coins = inner.account.scanner().coins();
        let mut inputs = Vec::new();
        for outpoint_str in &tx_template.input_outpoints {
            let outpoint = parse_outpoint(outpoint_str)?;
            let Some(entry) = coins.get(&outpoint) else {
                return Err(TemplateError::CoinNotFound(outpoint_str.clone()));
            };
            if matches!(entry.status(), CoinStatus::Spent | CoinStatus::BeingSpend) {
                return Err(TemplateError::NotSpendable(outpoint_str.clone()));
            }
            inputs.push(entry.coin.clone());
        }
        Ok(inputs)
    }

    /// Simulate a transaction without actually creating it.
    pub fn simulate_transaction(&self, tx_template: TransactionTemplate) -> TransactionSimulation {
        let err_sim = |kind, error: String| TransactionSimulation {
            kind,
            error,
            ..Default::default()
        };

        let Some(inner) = &self.inner else {
            return err_sim(
                crate::ffi::BackendErrorKind::Other,
                NOT_INITIALIZED.to_string(),
            );
        };

        let chain = match self.chain_view() {
            Ok(chain) => chain,
            Err(error) => return err_sim(crate::ffi::BackendErrorKind::Other, error),
        };
        let base = match &chain {
            Some(chain) => chain_tx_builder(inner, chain),
            None => inner.account.tx_builder(),
        };
        let externals = match Self::external_coins(inner, chain.as_ref(), &tx_template) {
            Ok(externals) => externals,
            Err(e) => return err_sim(crate::ffi::BackendErrorKind::InvalidInput, e),
        };
        let builder =
            match Self::build_tx_builder(inner, chain.as_ref(), &tx_template, &externals, base) {
                Ok(b) => b,
                Err(e) => {
                    return err_sim(crate::ffi::BackendErrorKind::InvalidInput, e.to_string())
                }
            };

        crate::tx_preview::simulation_preview(builder.simulate(), tx_template.fee_rate, &externals)
    }

    /// Every spend path for the coins `outpoints`: the key path first (left out when the
    /// internal key is unspendable), then leaves in DFS order. For a wsh() the paths of its
    /// policy.
    pub fn spend_leaves(&self, outpoints: Vec<String>) -> MusigSpendLeaves {
        let error = |error: String| MusigSpendLeaves {
            is_ok: false,
            error,
            leaves: Vec::new(),
            coins: Vec::new(),
        };
        let Some(inner) = &self.inner else {
            return error(NOT_INITIALIZED.to_string());
        };
        let chain = match self.chain_view() {
            Ok(chain) => chain,
            Err(e) => return error(e),
        };
        let outpoints = match outpoints
            .iter()
            .map(|outpoint| parse_outpoint(outpoint))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(outpoints) => outpoints,
            Err(e) => return error(e.to_string()),
        };
        match spend_leaves(&inner.account, chain.as_ref(), &outpoints) {
            Ok(leaves) => MusigSpendLeaves {
                is_ok: true,
                error: String::new(),
                leaves,
                coins: Vec::new(),
            },
            Err(e) => error(format!("Failed to list spend paths: {e}")),
        }
    }

    pub fn coin_spend_leaves(&self, outpoints: Vec<String>) -> MusigSpendLeaves {
        let mut listed = self.spend_leaves(outpoints.clone());
        for outpoint in outpoints {
            if !listed.is_ok {
                break;
            }
            let coin = self.spend_leaves(vec![outpoint.clone()]);
            listed.is_ok = coin.is_ok;
            listed.error = coin.error;
            listed.coins.push(MusigCoinLeaves {
                outpoint,
                leaves: coin.leaves,
            });
        }
        listed
    }

    /// How long each spend path still has to wait for each unspent coin, at the tip
    /// spend_leaves() reads.
    pub fn coin_locks(&self) -> MusigCoinLocks {
        match self.read_coin_locks() {
            Ok((leaves, coins)) => MusigCoinLocks {
                is_ok: true,
                error: String::new(),
                leaves,
                coins,
            },
            Err(error) => MusigCoinLocks {
                is_ok: false,
                error,
                leaves: Vec::new(),
                coins: Vec::new(),
            },
        }
    }

    fn read_coin_locks(&self) -> Result<(Vec<MusigSpendLeaf>, Vec<MusigCoinLock>), String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let chain = self.chain_view()?;
        let chain = chain.as_ref();
        // Read before the paths: one a new block opens meanwhile is open, never unknown.
        let tip = match chain {
            Some(chain) => chain.tip(),
            None => inner.account.header_store().and_then(|store| store.tip()),
        };
        let scanner = inner.account.scanner();
        let taproot = matches!(scanner.descriptor(), miniscript::Descriptor::Tr(_));
        let coins: Vec<Coin> = match chain {
            Some(chain) => chain.fundings().map(|(coin, _)| coin.clone()).collect(),
            None => scanner
                .coins()
                .into_values()
                .map(|entry| entry.coin)
                .collect(),
        };
        let locks = coins
            .iter()
            .filter(|coin| !matches!(coin.status, CoinStatus::Spent | CoinStatus::BeingSpend))
            .map(|coin| {
                let height = coin.height.and_then(|height| u32::try_from(height).ok());
                let paths = spend_leaves(&inner.account, chain, &[coin.outpoint])?
                    .iter()
                    .map(|leaf| path_lock(leaf, taproot, height, tip))
                    .collect();
                Ok(MusigCoinLock {
                    outpoint: coin.outpoint.to_string(),
                    paths,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok((spend_leaves(&inner.account, chain, &[])?, locks))
    }

    /// The unsigned PSBT of `tx_template`. Its change goes to the change index after the
    /// registered tip, left unregistered: building changes no account state.
    fn unsigned_psbt(
        inner: &MusigAccountInner,
        chain: Option<&ChainView>,
        tx_template: &TransactionTemplate,
    ) -> Result<bitcoin::Psbt, String> {
        let base = match chain {
            Some(chain) => chain_tx_builder(inner, chain),
            None => {
                let scanner = inner.account.scanner();
                let change = ChangeRecipientProvider::new(scanner.descriptor(), scanner.network())
                    .tip(change_tip(scanner));
                TxBuilder::new(Box::new(change)).coin_source(Box::new(scanner.coin_source()))
            }
        };
        let externals = Self::external_coins(inner, chain, tx_template)?;
        let mut builder = Self::build_tx_builder(inner, chain, tx_template, &externals, base)
            .map_err(|e| e.to_string())?;
        let psbt = builder.generate().map_err(|e| format!("{e:?}"))?;
        if externals.is_empty() {
            return Ok(psbt);
        }
        let mut psbt = PsbtV2::from_bitcoin_psbt(psbt).map_err(|e| format!("{e:?}"))?;
        externals.place(&mut psbt)?;
        psbt.into_bitcoin_psbt().map_err(|e| format!("{e:?}"))
    }

    pub fn adopt_transaction(
        &self,
        tx_template: TransactionTemplate,
        spend: MusigSpendLeaf,
        coin_paths: &[MusigCoinPath],
        psbt: &[u8],
    ) -> Box<PsbtResult> {
        match parse_unsigned_psbt(psbt) {
            Ok(psbt) => self.adopt(tx_template, spend, coin_paths, psbt),
            Err(error) => Box::new(PsbtResult::failed(error)),
        }
    }

    /// Hands `psbt` out as it would be adopted: registers its change index durably,
    /// refusing one an adoption or export took, and restricts it to `spend` and `coin_paths`.
    /// Starts no signing session and saves no PSBT.
    pub fn export_transaction(
        &self,
        tx_template: TransactionTemplate,
        spend: MusigSpendLeaf,
        coin_paths: &[MusigCoinPath],
        psbt: &[u8],
    ) -> Box<PsbtResult> {
        let failed = |error: String| {
            log::error!("export_transaction: {error}");
            Box::new(PsbtResult::failed(error))
        };
        let mut psbt = match parse_unsigned_psbt(psbt) {
            Ok(psbt) => psbt,
            Err(error) => return failed(error),
        };
        // Held so the change registration serializes with adopt.
        let _active = match self.active.lock() {
            Ok(active) => active,
            Err(error) => return failed(format!("Active attempt lock failed: {error}")),
        };
        let Some(inner) = &self.inner else {
            return Box::new(PsbtResult::failed_kind(
                crate::ffi::BackendErrorKind::Other,
                NOT_INITIALIZED.to_string(),
            ));
        };
        let chain = match self.chain_view() {
            Ok(chain) => chain,
            Err(error) => return failed(error),
        };
        if let Err(error) = Self::claim(
            inner,
            chain.as_ref(),
            &tx_template,
            &spend,
            coin_paths,
            &mut psbt,
        ) {
            return failed(error);
        }
        match prepared_psbt(&psbt) {
            Ok(result) => Box::new(result),
            Err(error) => failed(error),
        }
    }

    /// Ties `psbt` to `spend`, and its inputs of `coin_paths` each to its own path: refuses it
    /// unless these spend paths are available for its own inputs and it pays `tx_template` with
    /// its external inputs, restricts it to them, and registers its change index durably,
    /// refusing one another transaction took. Returns the spend paths as resolved for its
    /// inputs, the coins of `chain` while the account syncs from it: `spend` is taken by one
    /// of them at least, and by none of the others.
    fn claim(
        inner: &MusigAccountInner,
        chain: Option<&ChainView>,
        tx_template: &TransactionTemplate,
        spend: &MusigSpendLeaf,
        coin_paths: &[MusigCoinPath],
        psbt: &mut bitcoin::Psbt,
    ) -> Result<(MusigSpendLeaf, Vec<MusigCoinPath>), String> {
        let externals = Self::external_coins(inner, chain, tx_template)?;
        externals.placed_in(psbt)?;
        let outpoints: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .filter(|outpoint| !externals.spends(outpoint))
            .collect();
        if let Some(other) = coin_paths.iter().find(|coin| {
            !outpoints
                .iter()
                .any(|outpoint| outpoint.to_string() == coin.outpoint)
        }) {
            return Err(format!(
                "The transaction does not spend {}, given its own spend path",
                other.outpoint
            ));
        }
        let leaves = outpoints
            .iter()
            .map(|outpoint| spend_leaves(&inner.account, chain, &[*outpoint]))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("Cannot resolve selected spend path: {error}"))?;
        // A path keeps its position from a coin to another, not its leaf hash: the one of
        // `spend` is that of any of the coins, as the inputs are shuffled.
        let common = leaves
            .iter()
            .find_map(|leaves| position_of(leaves, spend).ok())
            .ok_or(PATH_UNAVAILABLE)?;
        let paths = outpoints
            .iter()
            .zip(leaves)
            .map(|(outpoint, leaves)| {
                let position = match coin_paths
                    .iter()
                    .find(|coin| coin.outpoint == outpoint.to_string())
                {
                    Some(coin) => position_of(&leaves, &coin.spend)?,
                    None => common,
                };
                let leaf = leaves.into_iter().nth(position).ok_or(PATH_UNAVAILABLE)?;
                Ok((*outpoint, leaf))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let network = inner.config.network.into();
        pays_template(inner.account.scanner(), chain, psbt, tx_template, network)?;
        for (outpoint, leaf) in &paths {
            restrict_spend_path(&inner.account, chain, psbt, outpoint, leaf)
                .map_err(|e| format!("Failed to restrict the spend path: {e}"))?;
        }
        // The path of the account's own coins wrote its own locktime.
        externals.apply_locks(&mut psbt.unsigned_tx)?;
        let recipients = template_recipients(tx_template, network);
        register_change(inner.account.scanner(), chain, psbt, &recipients)?;
        split_paths(paths, Some(spend)).ok_or_else(|| PATH_UNAVAILABLE.to_string())
    }

    /// Claims `psbt` for `spend` and `coin_paths`, saves it and makes it the active attempt.
    fn adopt(
        &self,
        tx_template: TransactionTemplate,
        spend: MusigSpendLeaf,
        coin_paths: &[MusigCoinPath],
        mut psbt: bitcoin::Psbt,
    ) -> Box<PsbtResult> {
        let failed = |error: String| {
            log::error!("adopt_transaction: {error}");
            Box::new(PsbtResult::failed(error))
        };
        let mut active = match self.active.lock() {
            Ok(active) => active,
            Err(error) => return failed(format!("Active attempt lock failed: {error}")),
        };

        let Some(inner) = &self.inner else {
            return Box::new(PsbtResult::failed_kind(
                crate::ffi::BackendErrorKind::Other,
                NOT_INITIALIZED.to_string(),
            ));
        };

        let chain = match self.chain_view() {
            Ok(chain) => chain,
            Err(error) => return failed(error),
        };
        let claimed = Self::claim(
            inner,
            chain.as_ref(),
            &tx_template,
            &spend,
            coin_paths,
            &mut psbt,
        );
        let (spend, coin_paths) = match claimed {
            Ok(paths) => paths,
            Err(error) => return failed(error),
        };

        if let Err(error) = crate::keys::ledger_nonces::start_attempt(&mut psbt) {
            return failed(error);
        }

        let mut result = match prepared_psbt(&psbt) {
            Ok(result) => result,
            Err(error) => return failed(error),
        };
        let external_wallets = match external_wallets(&tx_template, &psbt) {
            Ok(wallets) => wallets,
            Err(error) => return failed(error),
        };
        let psbt_v2_hex = result.bytes_v2_hex();
        let mut snapshot = MusigAttemptSnapshot {
            is_ok: true,
            psbt_v2_hex: psbt_v2_hex.clone(),
            external_wallets,
            signers: signers_of(&spend, &coin_paths),
            signatures_required: own_signatures_needed(&spend, &coin_paths),
            spend: spend.clone(),
            coin_paths: coin_paths.clone(),
            ..Default::default()
        };
        match self
            .saved_store()
            .and_then(|mut store| store.create(tx_template, spend, coin_paths, psbt_v2_hex))
        {
            Ok(saved) => {
                result.saved_record_id = saved.record_id;
                result.save_error = saved.save_error;
            }
            Err(error) => {
                result.save_error = format!("Prepared transaction is not persisted: {error}")
            }
        }
        snapshot.record_id = result.saved_record_id.clone();
        snapshot.save_error = result.save_error.clone();
        if let Err(error) = self.update_requests(&mut snapshot) {
            return failed(error);
        }
        *active = Some(snapshot);
        Box::new(result)
    }

    /// Per cosigner nonce and partial signature counts of the PSBT.
    pub fn round_status(&self, psbt_v2_hex: &str) -> MusigRoundStatus {
        let Some(inner) = &self.inner else {
            return signing_wallets::round_status(Err(NOT_INITIALIZED.to_string()));
        };
        signing_wallets::round_status(decode_psbt(psbt_v2_hex).and_then(|psbt| {
            inner
                .account
                .musig_status(&psbt)
                .map(Some)
                .map_err(|e| format!("Failed to read the signing round: {e}"))
        }))
    }

    /// Aggregate the partial signatures and keep the finalized PSBT alongside the tx.
    pub fn finalize_psbt(&self, psbt_v2_hex: &str) -> MusigFinalizeResult {
        let saved = self.saved_store().and_then(|store| {
            store
                .records()
                .iter()
                .find(|record| record.current_psbt_v2_hex == psbt_v2_hex)
                .map_or_else(
                    || Ok(Default::default()),
                    |record| Ok((record.id.clone(), wallets_of(record)?)),
                )
        });
        match saved {
            Ok((record_id, wallets)) => self.finalize_wallets(psbt_v2_hex, &wallets, &record_id),
            Err(error) => MusigFinalizeResult {
                error,
                ..MusigFinalizeResult::default()
            },
        }
    }

    /// `finalize_psbt` of a transaction that spends coins of `wallets` too.
    /// Keeps the transaction in the saved PSBT `record_id`, empty for none.
    fn finalize_wallets(
        &self,
        psbt_v2_hex: &str,
        wallets: &[MusigExternalWallet],
        record_id: &str,
    ) -> MusigFinalizeResult {
        let failed = |error| MusigFinalizeResult {
            error,
            ..MusigFinalizeResult::default()
        };
        let Some(inner) = &self.inner else {
            return failed(NOT_INITIALIZED.to_string());
        };
        let mut psbt = match decode_psbt(psbt_v2_hex) {
            Ok(psbt) => psbt,
            Err(e) => return failed(e),
        };
        if let Err(e) = signing_wallets::aggregate(&mut psbt, wallets) {
            return failed(format!("Failed to finalize PSBT: {e}"));
        }
        let tx = match inner.account.finalize(&mut psbt) {
            Ok(tx) => tx,
            Err(e) => return failed(format!("Failed to finalize PSBT: {e}")),
        };
        let finalized = match PsbtV2::from_bitcoin_psbt(psbt).and_then(|v2| v2.serialize()) {
            Ok(bytes) => hex::encode(bytes),
            Err(e) => return failed(format!("Failed to serialize finalized PSBT: {e:?}")),
        };
        let tx_hex = serialize_hex(&tx);
        let save_error = match self.saved_store() {
            Ok(store) if record_id.is_empty() => store.error(),
            Ok(mut store) => match store.finalized(record_id, &finalized, &tx_hex) {
                Ok(()) => store.error(),
                Err(error) => format!("Finalized transaction is not persisted: {error}"),
            },
            Err(error) => error,
        };
        MusigFinalizeResult {
            is_ok: true,
            error: String::new(),
            psbt_v2_hex: finalized,
            value: tx_hex.clone(),
            tx_hex,
            save_error,
        }
    }

    fn saved_store(&self) -> LockedStore<'_> {
        self.inner
            .as_ref()
            .ok_or_else(|| NOT_INITIALIZED.to_string())?
            .saved_psbts
            .lock()
            .map_err(|e| format!("Saved PSBT state lock failed: {e}"))
    }

    fn saved_entry(&self, record: &crate::ffi::SavedPsbtRecord) -> Result<SavedPsbtEntry, String> {
        let inner = self
            .inner
            .as_ref()
            .ok_or_else(|| NOT_INITIALIZED.to_string())?;
        let mut entry = frozen_entry(record)?;
        let wallets = wallets_of(record)?;
        entry.signatures_required = signatures_needed(record, &wallets);
        entry.signatures_known = record.spend.threshold > 0;
        let finalized = !record.finalized_tx_hex.is_empty();
        // A plugin may save fields no signature is read from: that PSBT alone tells it.
        let (signatures, unreadable) =
            match self.signatures_in(record, &wallets, &record.current_psbt_v2_hex, finalized) {
                Ok(signatures) => (signatures, String::new()),
                Err(error) => ((0, 0), error),
            };
        let (own, complete) = signatures;
        entry.signatures_complete = complete;
        entry.own_signed = finalized
            || (entry.signatures_known
                && own >= own_signatures_needed(&record.spend, &record.coin_paths));
        entry.attempts.push(SavedPsbtAttemptState {
            attempt_id: record.attempt_id,
            active: true,
            signatures_complete: entry.signatures_complete,
        });
        // While a reset is pending, the active attempt is also the last archived one.
        for attempt in record
            .archived_attempts
            .iter()
            .rev()
            .filter(|attempt| attempt.attempt_id != record.attempt_id)
        {
            entry.attempts.push(SavedPsbtAttemptState {
                attempt_id: attempt.attempt_id,
                active: false,
                signatures_complete: self
                    .signatures_in(record, &wallets, &attempt.current_psbt_v2_hex, false)?
                    .1,
            });
        }
        let scanner = inner.account.scanner();
        let history: Vec<_> = scanner.tx_history().iter().map(KnownTx::from).collect();
        let coins = scanner.coins();
        apply_chain_state(&mut entry, &history, |spent| {
            coins.iter().any(|(outpoint, coin)| {
                outpoint.to_string() == spent
                    && matches!(coin.status(), CoinStatus::Spent | CoinStatus::BeingSpend)
            })
        });
        if !unreadable.is_empty() {
            entry.warning = unreadable;
        }
        Ok(entry)
    }

    /// How many of the signatures `record` needs `psbt_v2_hex` holds, those of the account's
    /// coins then in all: every one once `finalized`. `wallets` are the other ones it spends
    /// coins of.
    fn signatures_in(
        &self,
        record: &SavedPsbtRecord,
        wallets: &[MusigExternalWallet],
        psbt_v2_hex: &str,
        finalized: bool,
    ) -> Result<(u32, u32), String> {
        if finalized {
            return Ok((
                own_signatures_needed(&record.spend, &record.coin_paths),
                signatures_needed(record, wallets),
            ));
        }
        let mut wallets = wallets.to_vec();
        let request = signing_wallets::update(psbt_v2_hex, &mut wallets)?;
        let (_, own) = self.own_signatures(&record.spend, &record.coin_paths, &request)?;
        let external: usize = wallets.iter().map(|wallet| wallet.signers_done.len()).sum();
        Ok((own, own + external as u32))
    }

    /// Of the signers of the account's coins, spent by `spend` and `coin_paths`, those who
    /// signed `request`, theirs, on every path of theirs, and how many of the signatures these
    /// paths need are in.
    fn own_signatures(
        &self,
        spend: &MusigSpendLeaf,
        coin_paths: &[MusigCoinPath],
        request: &str,
    ) -> Result<(Vec<String>, u32), String> {
        if coin_paths.is_empty() {
            let round = self.round_status(request);
            let done = signing_wallets::signed_by(&spend.fingerprints, request, &round)?;
            let count = (done.len() as u32).min(spend.threshold);
            return Ok((done, count));
        }
        let mut done = signers_of(spend, coin_paths);
        let mut count = 0;
        for path in distinct_paths(spend, coin_paths) {
            let request = signing_wallets::path_request(request, |outpoint| {
                let own = coin_paths.iter().find(|coin| coin.outpoint == *outpoint);
                same_path(own.map_or(spend, |coin| &coin.spend), path)
            })?;
            let round = self.round_status(&request);
            let signed = signing_wallets::signed_by(&path.fingerprints, &request, &round)?;
            count += (signed.len() as u32).min(path.threshold);
            done.retain(|signer| !path.fingerprints.contains(signer) || signed.contains(signer));
        }
        Ok((done, count))
    }

    pub fn saved_psbts(&self, include_confirmed: bool) -> SavedPsbtList {
        saved_psbt::listed(self.saved_store(), include_confirmed, |record| {
            self.saved_entry(record)
        })
    }

    pub fn restore_saved_psbt(&self, id: &str) -> SavedPsbtRestore {
        saved_psbt::restored(self.saved_store(), id, |record| self.saved_entry(record))
    }

    pub fn update_saved_psbt(&self, id: &str, psbt_v2_hex: &str) -> SavedPsbtMutation {
        self.saved_store()
            .and_then(|mut store| store.update(id, psbt_v2_hex))
            .unwrap_or_else(mutation_error)
    }

    pub fn reset_saved_psbt(&self, id: &str) -> SavedPsbtReset {
        let mut store = match self.saved_store() {
            Ok(store) => store,
            Err(error) => {
                return SavedPsbtReset {
                    error,
                    ..Default::default()
                }
            }
        };
        let wallets = match store.get(id).and_then(wallets_of) {
            Ok(wallets) => wallets,
            Err(error) => {
                return SavedPsbtReset {
                    error,
                    ..Default::default()
                }
            }
        };
        let result = store.reset(id, |current, baseline| {
            let mut reset =
                musig_session_restart(self.network(), &self.descriptor(), current, baseline);
            for descriptor in signing_wallets::musig_descriptors(&wallets) {
                if reset.is_ok {
                    reset = musig_session_restart(
                        self.network(),
                        descriptor,
                        current,
                        &reset.psbt_v2_hex,
                    );
                }
            }
            if reset.is_ok {
                signing_wallets::merge_preimages(&reset.psbt_v2_hex, current)
            } else {
                Err(reset.error)
            }
        });
        let reset_pending = store.get(id).is_ok_and(|record| record.reset_pending);
        match result {
            Ok(psbt_v2_hex) => SavedPsbtReset {
                is_ok: true,
                psbt_v2_hex,
                save_error: store.error(),
                reset_pending,
                error: String::new(),
            },
            Err(error) => SavedPsbtReset {
                error,
                reset_pending,
                save_error: store.error(),
                ..Default::default()
            },
        }
    }

    pub fn label_saved_psbt(&self, id: &str, label: String) -> SavedPsbtMutation {
        self.saved_store()
            .and_then(|mut store| store.label(id, label))
            .unwrap_or_else(mutation_error)
    }

    pub fn delete_saved_psbt(&self, id: &str) -> SavedPsbtMutation {
        self.saved_store()
            .and_then(|mut store| store.delete(id))
            .unwrap_or_else(mutation_error)
    }

    pub fn retry_saved_psbts(&self) -> SavedPsbtMutation {
        saved_psbt::retried(self.saved_store())
    }

    /// Saves the PSBT `text` holds, ready to sign: it must spend at least one of the
    /// account's coins, each on one of its spend paths, which its input is then restricted
    /// to, its change carrying the derivation of its index. A PSBT of a transaction already
    /// saved is merged into that saved PSBT instead.
    pub fn import_psbt(&self, text: &[u8]) -> SavedPsbtImport {
        self.imported_psbt(text).unwrap_or_else(|error| {
            log::error!("import_psbt: {error}");
            import_error(error)
        })
    }

    /// See the bridge declaration.
    pub fn merge_psbt(&self, id: &str, text: &[u8]) -> SavedPsbtImport {
        self.merged_psbt(id, text).unwrap_or_else(import_error)
    }

    fn merged_psbt(&self, id: &str, text: &[u8]) -> Result<SavedPsbtImport, String> {
        let psbt = decode_psbt_text(text)?;
        let identity = PsbtIdentity::of(&psbt)?;
        let record = self.saved_store()?.get(id)?.clone();
        if !PsbtIdentity::read(&record.current_psbt_v2_hex)?.same_transaction(&identity) {
            return Err(ANOTHER_TRANSACTION.into());
        }
        let psbt_v2_hex = hex::encode(psbt.serialize().map_err(|e| format!("{e:?}"))?);
        let merged = self.merge_import(&record, &psbt_v2_hex)?;
        Ok(SavedPsbtImport {
            txid: identity.id().to_string(),
            ..merged
        })
    }

    /// See the bridge declaration.
    pub fn overwrite_psbt(&self, id: &str, psbt_v2_hex: &str) -> SavedPsbtImport {
        self.overwritten_psbt(id, psbt_v2_hex)
            .unwrap_or_else(import_error)
    }

    fn overwritten_psbt(&self, id: &str, psbt_v2_hex: &str) -> Result<SavedPsbtImport, String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let psbt = decode_psbt(psbt_v2_hex)?;
        // Held so that the saved PSBT does not become the active attempt meanwhile.
        let active = self
            .active
            .lock()
            .map_err(|e| format!("Active attempt lock failed: {e}"))?;
        let previous = self.replaceable(id, active.as_ref())?;
        let chain = self.chain_view()?;
        let chain = chain.as_ref();
        let mut stated = stated_psbt(inner, chain, &psbt)?;
        keep_told(&mut stated.tx_template, &psbt, &previous)?;
        keep_change(inner.account.scanner(), chain, &psbt)?;
        let saved = self.saved_store()?.replace_written(
            id,
            stated.tx_template,
            stated.spend,
            stated.coin_paths,
            psbt_v2_hex.trim().to_lowercase(),
        )?;
        self.retire_nonces_of(&previous);
        Ok(SavedPsbtImport {
            is_ok: true,
            error: String::new(),
            save_error: saved.save_error,
            record_id: saved.record_id,
            txid: psbt.unsigned_tx.compute_txid().to_string(),
            merged: false,
        })
    }

    /// Retires the nonces taken to sign `record`, another PSBT being saved in its place.
    fn retire_nonces_of(&self, record: &SavedPsbtRecord) {
        let wallets = wallets_of(record).unwrap_or_default();
        let own = self.descriptor();
        signing_wallets::retire_nonces(
            self.network(),
            std::iter::once(own.as_str())
                .chain(wallets.iter().map(|wallet| wallet.descriptor.as_str())),
            &record.current_psbt_v2_hex,
        );
    }

    fn imported_psbt(&self, text: &[u8]) -> Result<SavedPsbtImport, String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let v2 = decode_psbt_text(text)?;
        let identity = PsbtIdentity::of(&v2)?;
        let saved = self
            .saved_store()?
            .of_transaction(&identity)
            .map(|record| record.id.clone());
        if let Some(id) = saved {
            return self.merged_psbt(&id, text);
        }
        let mut psbt_v2_hex = hex::encode(v2.serialize().map_err(|e| format!("{e:?}"))?);
        let psbt = v2
            .into_bitcoin_psbt()
            .map_err(|e| format!("Invalid PSBT: {e:?}"))?;

        let chain = self.chain_view()?;
        let chain = chain.as_ref();
        let stated = stated_psbt(inner, chain, &psbt)?;
        if stated.restricted != psbt {
            psbt_v2_hex = prepared_psbt(&stated.restricted)?.bytes_v2_hex();
        }
        import_change(inner.account.scanner(), chain, &psbt)?;
        let saved = self.saved_store()?.create(
            stated.tx_template,
            stated.spend,
            stated.coin_paths,
            psbt_v2_hex,
        )?;
        Ok(SavedPsbtImport {
            is_ok: true,
            error: String::new(),
            save_error: saved.save_error,
            record_id: saved.record_id,
            txid: psbt.unsigned_tx.compute_txid().to_string(),
            merged: false,
        })
    }

    pub fn draft_psbt(&self, replaced: &str, tx_template: TransactionTemplate) -> PsbtDraft {
        self.drafted(replaced, tx_template)
            .unwrap_or_else(|error| PsbtDraft {
                error,
                ..PsbtDraft::default()
            })
    }

    fn drafted(
        &self,
        replaced: &str,
        tx_template: TransactionTemplate,
    ) -> Result<PsbtDraft, String> {
        let previous = {
            let active = self
                .active
                .lock()
                .map_err(|e| format!("Active attempt lock failed: {e}"))?;
            self.replaced(replaced, active.as_ref())?
        };
        let crafted = if tx_template.input_outpoints.is_empty() {
            self.select_transaction_coins(tx_template)
        } else {
            self.craft_transaction(tx_template)
        };
        if !crafted.complete {
            return Err(crafted.error);
        }
        let tx_template = crafted.transaction;
        let unsigned = self.finalize_transaction(tx_template.clone());
        if !unsigned.is_ok {
            return Err(unsigned.error);
        }
        let leaves = self.spend_leaves(tx_template.input_outpoints.clone());
        if !leaves.is_ok {
            return Err(leaves.error);
        }
        let (previous, kept) = previous.map_or((None, Vec::new()), |record| {
            (Some(record.spend), record.coin_paths)
        });
        let spend = draft_path(leaves.leaves, previous).ok_or("The account has no spend path")?;
        let coin_paths = kept
            .into_iter()
            .filter(|coin| tx_template.input_outpoints.contains(&coin.outpoint))
            .filter(|coin| {
                let now = self.spend_leaves(vec![coin.outpoint.clone()]).leaves;
                now.iter()
                    .any(|leaf| leaf.spendable && same_path(leaf, &coin.spend))
            })
            .collect();
        Ok(PsbtDraft {
            is_ok: true,
            error: String::new(),
            tx_template,
            spend,
            coin_paths,
            psbt: unsigned.psbt,
        })
    }

    pub fn save_draft(&self, replaced: &str, draft: PsbtDraft) -> SavedPsbtImport {
        self.saved_draft(replaced, draft)
            .unwrap_or_else(import_error)
    }

    fn saved_draft(&self, replaced: &str, draft: PsbtDraft) -> Result<SavedPsbtImport, String> {
        let mut psbt = parse_unsigned_psbt(&draft.psbt)?;
        // Held so the change registration serializes with adopt, and the replaced PSBT does
        // not become the active attempt meanwhile.
        let active = self
            .active
            .lock()
            .map_err(|e| format!("Active attempt lock failed: {e}"))?;
        let previous = self.replaced(replaced, active.as_ref())?;
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let chain = self.chain_view()?;
        let (spend, coin_paths) = Self::claim(
            inner,
            chain.as_ref(),
            &draft.tx_template,
            &draft.spend,
            &draft.coin_paths,
            &mut psbt,
        )?;
        crate::keys::ledger_nonces::start_attempt(&mut psbt)?;
        let psbt_v2_hex = prepared_psbt(&psbt)?.bytes_v2_hex();
        let mut store = self.saved_store()?;
        let saved = match previous {
            Some(record) => {
                let saved = store.replace_written(
                    &record.id,
                    draft.tx_template,
                    spend,
                    coin_paths,
                    psbt_v2_hex,
                )?;
                self.retire_nonces_of(&record);
                saved
            }
            None => store.create(draft.tx_template, spend, coin_paths, psbt_v2_hex)?,
        };
        Ok(SavedPsbtImport {
            is_ok: true,
            error: String::new(),
            save_error: saved.save_error,
            record_id: saved.record_id,
            txid: psbt.unsigned_tx.compute_txid().to_string(),
            merged: false,
        })
    }

    /// The saved PSBT `id` a template takes the place of, None for an empty one.
    fn replaced(
        &self,
        id: &str,
        active: Option<&MusigAttemptSnapshot>,
    ) -> Result<Option<SavedPsbtRecord>, String> {
        if id.is_empty() {
            return Ok(None);
        }
        self.replaceable(id, active).map(Some)
    }

    /// The saved PSBT `id`, the `active` attempt refused.
    fn replaceable(
        &self,
        id: &str,
        active: Option<&MusigAttemptSnapshot>,
    ) -> Result<SavedPsbtRecord, String> {
        self.saved_store()?
            .replaceable(id, active.map(|active| active.record_id.as_str()))
    }

    /// Merges the imported `psbt_v2_hex` into `record`, the saved PSBT of its transaction:
    /// through the active attempt when it is that one.
    fn merge_import(
        &self,
        record: &SavedPsbtRecord,
        psbt_v2_hex: &str,
    ) -> Result<SavedPsbtImport, String> {
        if !record.finalized_tx_hex.is_empty() {
            return Err("This transaction is already saved and finalized".into());
        }
        let active = self
            .active
            .lock()
            .map_err(|e| format!("Active attempt lock failed: {e}"))?
            .as_ref()
            .is_some_and(|active| active.record_id == record.id);
        let save_error = if active {
            let snapshot = self.accept_signed_progress(psbt_v2_hex);
            if !snapshot.is_ok {
                return Err(snapshot.error);
            }
            snapshot.save_error
        } else {
            let merged = signing_wallets::merge_answer(
                &record.current_psbt_v2_hex,
                &wallets_of(record)?,
                psbt_v2_hex,
            )?;
            let saved = self.update_saved_psbt(&record.id, &merged);
            if !saved.is_ok {
                return Err(saved.error);
            }
            saved.save_error
        };
        Ok(SavedPsbtImport {
            is_ok: true,
            error: String::new(),
            save_error,
            record_id: record.id.clone(),
            merged: true,
            ..SavedPsbtImport::default()
        })
    }

    pub fn take_changed_psbts(&self) -> Vec<String> {
        saved_psbt::changed_ids(self.saved_store())
    }

    pub fn saved_psbt_error(&self) -> String {
        match self.saved_store() {
            Ok(store) => store.error(),
            Err(error) => error,
        }
    }

    pub fn active_attempt(&self) -> MusigAttemptSnapshot {
        let snapshot = match self.active.lock() {
            Ok(active) => active
                .clone()
                .unwrap_or_else(|| attempt_error("No active attempt".into())),
            Err(error) => attempt_error(format!("Active attempt lock failed: {error}")),
        };
        self.with_allocation(snapshot)
    }

    /// The snapshot with `nonces_allocated` read for it.
    fn with_allocation(&self, mut snapshot: MusigAttemptSnapshot) -> MusigAttemptSnapshot {
        snapshot.nonces_allocated = snapshot.is_ok && self.nonces_allocated(&snapshot);
        snapshot
    }

    /// Whether any provider durably took a cache session for this attempt. Read from
    /// the in-memory snapshots only, so it stays safe next to the attempt lock.
    fn nonces_allocated(&self, snapshot: &MusigAttemptSnapshot) -> bool {
        let Ok(real) = decode_psbt(&snapshot.psbt_v2_hex) else {
            return false;
        };
        let took = |policy: &str, signers: &[String]| {
            let Ok(policy) = crate::keys::musig_sessions::descriptor(policy) else {
                return false;
            };
            signers.iter().any(|signer| {
                let Ok(fingerprint) = Fingerprint::from_str(signer) else {
                    return false;
                };
                crate::keys::musig_sessions::binding(&real, &policy, fingerprint).is_ok_and(
                    |binding| crate::keys::musig_sessions::binding_allocated(fingerprint, binding),
                )
            })
        };
        took(&self.descriptor(), &snapshot.signers)
            || snapshot
                .external_wallets
                .iter()
                .any(|wallet| took(&wallet.descriptor, &wallet.signers))
    }

    pub fn active_signing_plan(
        &self,
        wallet: usize,
        devices: Vec<crate::ffi::LiveDevice>,
    ) -> crate::ffi::SigningPlan {
        let failed = |error: String| crate::ffi::SigningPlan {
            is_ok: false,
            error,
            candidates: Vec::new(),
            sp_outputs_pending: false,
            musig_inputs: false,
        };
        let snapshot = self.active_attempt();
        if !snapshot.is_ok {
            return failed(snapshot.error);
        }
        if snapshot.reset_pending {
            return failed("Active attempt requires reset".into());
        }
        let (request, signers) = match wallet.checked_sub(1) {
            None => (&snapshot.request_psbt_v2_hex, &snapshot.signers),
            Some(index) => match snapshot.external_wallets.get(index) {
                Some(wallet) => (&wallet.psbt_v2_hex, &wallet.signers),
                None => return failed("The transaction spends no such wallet".into()),
            },
        };
        let mut plan = crate::keys::bridge::musig_session_plan(self.network(), request, devices);
        plan.candidates.retain(|candidate| {
            signers
                .iter()
                .any(|signer| signer.eq_ignore_ascii_case(&candidate.fingerprint))
        });
        plan
    }

    pub fn clear_active_attempt(&self) -> bool {
        match self.active.lock() {
            Ok(mut active) => {
                *active = None;
                true
            }
            Err(error) => {
                log::error!("Active attempt lock failed: {error}");
                false
            }
        }
    }

    pub fn accept_signed_progress(&self, answer: &str) -> MusigAttemptSnapshot {
        let mut guard = match self.active.lock() {
            Ok(guard) => guard,
            Err(error) => return attempt_error(format!("Active attempt lock failed: {error}")),
        };
        let Some(active) = guard.as_mut() else {
            return attempt_error("No active attempt".into());
        };
        if active.reset_pending {
            return attempt_error("Active attempt cannot accept signing progress".into());
        }
        let merged = match signing_wallets::merge_answer(
            &active.psbt_v2_hex,
            &active.external_wallets,
            answer,
        ) {
            Ok(merged) => merged,
            Err(error) => return attempt_error(error),
        };
        if !active.tx_hex.is_empty() {
            return self.with_allocation(active.clone());
        }
        if !active.record_id.is_empty() {
            let saved = self.update_saved_psbt(&active.record_id, &merged);
            if !saved.is_ok {
                return attempt_error(saved.error);
            }
            active.save_error = saved.save_error;
        }
        active.psbt_v2_hex = merged;
        self.advance_attempt(active);
        self.with_allocation(active.clone())
    }

    /// Writes what the signers of each wallet of `active` are asked to sign now, and who of
    /// them signed.
    fn update_requests(&self, active: &mut MusigAttemptSnapshot) -> Result<(), String> {
        active.request_psbt_v2_hex =
            signing_wallets::update(&active.psbt_v2_hex, &mut active.external_wallets)?;
        (active.signers_done, active.signatures_complete) = self.own_signatures(
            &active.spend,
            &active.coin_paths,
            &active.request_psbt_v2_hex,
        )?;
        Ok(())
    }

    fn advance_attempt(&self, active: &mut MusigAttemptSnapshot) {
        active.finalize_error.clear();
        if active.reset_pending || !active.tx_hex.is_empty() {
            return;
        }
        if let Err(error) = self.update_requests(active) {
            active.error = error;
            active.is_ok = false;
            return;
        }
        let own = self.round_status(&active.request_psbt_v2_hex);
        let rounds: Vec<_> = std::iter::once(&own)
            .chain(active.external_wallets.iter().map(|wallet| &wallet.round))
            .collect();
        if let Some(failed) = rounds.iter().find(|status| !status.is_ok) {
            active.error = failed.error.clone();
            active.is_ok = false;
            return;
        }
        // The signatures may all be in: the transaction stays open for the preimage.
        if signing_wallets::waits_for_preimage(&active.external_wallets) {
            return;
        }
        let at = |round: MusigRound| rounds.iter().any(|status| status.round == round);
        let readiness = if at(MusigRound::Nonces) || at(MusigRound::PartialSigs) {
            Ok(false)
        } else if at(MusigRound::NotMusig)
            || !active.coin_paths.is_empty()
            || signing_wallets::on_several_paths(&active.external_wallets)
        {
            let all_signed = active.spend.threshold > 0
                && active.signatures_complete >= active.signatures_required
                && active.external_wallets.iter().all(|wallet| {
                    !wallet.signers.is_empty() && wallet.signers_done.len() == wallet.signers.len()
                });
            self.ordinary_transaction_ready(
                &active.psbt_v2_hex,
                &active.external_wallets,
                all_signed,
            )
        } else {
            Ok(true)
        };
        let ready = match readiness {
            Ok(ready) => ready,
            Err(error) => {
                active.finalize_error = error;
                return;
            }
        };
        if !ready {
            return;
        }
        let finalized = self.finalize_wallets(
            &active.psbt_v2_hex,
            &active.external_wallets,
            &active.record_id,
        );
        if !finalized.is_ok {
            active.finalize_error = finalized.error;
            return;
        }
        active.psbt_v2_hex = finalized.psbt_v2_hex;
        active.tx_hex = finalized.tx_hex;
        if !active.record_id.is_empty() || !finalized.save_error.is_empty() {
            active.save_error = finalized.save_error;
        }
    }

    fn ordinary_transaction_ready(
        &self,
        psbt_v2_hex: &str,
        wallets: &[MusigExternalWallet],
        all_signed: bool,
    ) -> Result<bool, String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let mut psbt = decode_psbt(psbt_v2_hex)?;
        signing_wallets::aggregate(&mut psbt, wallets)?;
        // Trial finalization is pure; candidate progress does not imply policy satisfaction.
        match inner.account.finalize(&mut psbt) {
            Ok(_) => Ok(true),
            // No signature is left to wait for: one of them may be of another transaction.
            Err(bwk::account::Error::Finalize(error)) if all_signed => Err(format!(
                "Every signature is in, but the transaction cannot be finalized: {error}"
            )),
            Err(bwk::account::Error::Finalize(_)) => Ok(false),
            Err(error) => Err(format!("Failed to check transaction satisfaction: {error}")),
        }
    }

    pub fn finalize_active_attempt(&self) -> MusigAttemptSnapshot {
        let mut guard = match self.active.lock() {
            Ok(guard) => guard,
            Err(error) => return attempt_error(format!("Active attempt lock failed: {error}")),
        };
        let Some(active) = guard.as_mut() else {
            return attempt_error("No active attempt".into());
        };
        self.advance_attempt(active);
        active.clone()
    }

    pub fn activate_saved_psbt(&self, id: &str) -> SavedPsbtRestore {
        let mut active = match self.active.lock() {
            Ok(active) => active,
            Err(error) => {
                return SavedPsbtRestore {
                    error: format!("Active attempt lock failed: {error}"),
                    ..Default::default()
                }
            }
        };
        let mut restored = self.restore_saved_psbt(id);
        if !restored.is_ok {
            return restored;
        }
        let record = &restored.entry.record;
        let external_wallets = match wallets_of(record) {
            Ok(wallets) => wallets,
            Err(error) => {
                return SavedPsbtRestore {
                    error,
                    ..Default::default()
                }
            }
        };
        let mut snapshot = MusigAttemptSnapshot {
            is_ok: true,
            psbt_v2_hex: record.current_psbt_v2_hex.clone(),
            request_psbt_v2_hex: record.current_psbt_v2_hex.clone(),
            external_wallets,
            tx_hex: record.finalized_tx_hex.clone(),
            record_id: record.id.clone(),
            signers: signers_of(&record.spend, &record.coin_paths),
            signatures_required: own_signatures_needed(&record.spend, &record.coin_paths),
            spend: record.spend.clone(),
            coin_paths: record.coin_paths.clone(),
            reset_pending: record.reset_pending,
            save_error: restored.save_error.clone(),
            ..Default::default()
        };
        self.advance_attempt(&mut snapshot);
        restored.is_ok = snapshot.is_ok;
        restored.error = snapshot.error.clone();
        restored.entry.record.current_psbt_v2_hex = snapshot.psbt_v2_hex.clone();
        restored.entry.record.finalized_tx_hex = snapshot.tx_hex.clone();
        restored.save_error = snapshot.save_error.clone();
        *active = Some(snapshot);
        restored
    }

    pub fn reset_active_attempt(&self) -> MusigAttemptSnapshot {
        let mut guard = match self.active.lock() {
            Ok(guard) => guard,
            Err(error) => return attempt_error(format!("Active attempt lock failed: {error}")),
        };
        let Some(active) = guard.as_mut() else {
            return attempt_error("No active attempt".into());
        };
        let reset = self.reset_saved_psbt(&active.record_id);
        if !reset.is_ok {
            active.reset_pending |= reset.reset_pending;
            if !reset.save_error.is_empty() {
                active.save_error = reset.save_error;
            }
            let mut failure = active.clone();
            failure.is_ok = false;
            failure.error = reset.error;
            return failure;
        }
        active.reset_pending = reset.reset_pending;
        active.save_error = reset.save_error;
        active.psbt_v2_hex = reset.psbt_v2_hex;
        active.tx_hex.clear();
        active.finalize_error.clear();
        if let Err(error) = self.update_requests(active) {
            return attempt_error(error);
        }
        active.clone()
    }

    pub fn require_active_restart(&self) -> MusigAttemptSnapshot {
        match self.active.lock() {
            Ok(mut guard) => match guard.as_mut() {
                Some(active) => {
                    if active.tx_hex.is_empty() {
                        active.reset_pending = true;
                    }
                    active.clone()
                }
                None => attempt_error("No active attempt".into()),
            },
            Err(error) => attempt_error(format!("Active attempt lock failed: {error}")),
        }
    }
}

/// The wallets other than the account's own the PSBT of `record` spends coins of.
fn wallets_of(record: &SavedPsbtRecord) -> Result<Vec<MusigExternalWallet>, String> {
    external_wallets(
        &record.tx_template,
        &decode_psbt(&record.original_psbt_v2_hex)?,
    )
}

/// The signatures `record` needs, those of the other `wallets` it spends coins of included.
fn signatures_needed(record: &SavedPsbtRecord, wallets: &[MusigExternalWallet]) -> u32 {
    let external: usize = wallets.iter().map(|wallet| wallet.signers.len()).sum();
    own_signatures_needed(&record.spend, &record.coin_paths) + external as u32
}

fn attempt_error(error: String) -> MusigAttemptSnapshot {
    MusigAttemptSnapshot {
        error,
        ..Default::default()
    }
}

// Account UI services
impl MusigAccount {
    pub fn funds_snapshot(&self) -> FundsSnapshot {
        if self.inner.is_none() {
            return services::funds_failed(NOT_INITIALIZED.into());
        }
        let chain = match self.chain_view() {
            Ok(chain) => chain,
            Err(error) => return services::funds_failed(error),
        };
        // Coins first: a transaction written meanwhile still covers them.
        let coins = match &chain {
            Some(chain) => match self.chain_coins(chain) {
                Ok(coins) => coins,
                Err(error) => return services::funds_failed(error),
            },
            None => self.coins(),
        };
        let balance = self.spendable_coins();
        match self.tx_snapshot() {
            Ok(snapshot) => {
                let spendable = self.spendable_now(chain.as_ref(), &coins);
                services::funds(coins, spendable, balance, wallet_history(snapshot.history))
            }
            Err(error) => services::funds_failed(error),
        }
    }

    /// Every coin of `chain`, spent ones included, labelled from the account's labels. The
    /// backend reports no block time.
    fn chain_coins(&self, chain: &ChainView) -> Result<Vec<RustCoin>, String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let labels = inner.account.scanner().label_store();
        let labels = labels
            .lock()
            .map_err(|e| format!("Label lock failed: {e}"))?;
        Ok(chain
            .fundings()
            .map(|(coin, _)| RustCoin {
                outpoint: coin.outpoint.to_string(),
                value: coin.value().to_sat(),
                height: coin.height.unwrap_or(0) as u32,
                timestamp: 0,
                label: labels.outpoint(coin.outpoint).unwrap_or_default(),
                spent: matches!(coin.status, CoinStatus::Spent | CoinStatus::BeingSpend),
                account_type: account_type(coin).to_string(),
            })
            .collect())
    }

    /// The unspent coins a spend path can spend now: a timelocked path counts only once its
    /// lock is met, at `chain`'s tip while the account syncs from it (where an immature
    /// coinbase is not spendable either), at the validated tip otherwise.
    fn spendable_now(&self, chain: Option<&ChainView>, coins: &[RustCoin]) -> Vec<String> {
        let Some(inner) = &self.inner else {
            return Vec::new();
        };
        coins
            .iter()
            .filter(|coin| !coin.spent)
            .filter(|coin| {
                parse_outpoint(&coin.outpoint).is_ok_and(|outpoint| {
                    chain.is_none_or(|chain| chain.spendable(&outpoint))
                        && spend_leaves(&inner.account, chain, &[outpoint])
                            .is_ok_and(|leaves| leaves.iter().any(|leaf| leaf.spendable))
                })
            })
            .map(|coin| coin.outpoint.clone())
            .collect()
    }

    pub fn labels(&self) -> LabelSnapshot {
        match &self.inner {
            Some(inner) => {
                services::label_snapshot(&[inner.account.scanner().label_store().as_ref()])
            }
            None => services::labels_failed(NOT_INITIALIZED.into()),
        }
    }

    pub fn set_label(&self, kind: LabelKind, id: String, text: String) -> LabelEditResult {
        let Some(inner) = &self.inner else {
            return services::label_failed(NOT_INITIALIZED.into());
        };
        let key = match services::label_key(kind, &id, inner.config.network.into()) {
            Ok(key) => key,
            Err(error) => return services::label_failed(error),
        };
        let scanner = inner.account.scanner();
        services::label_edit(scanner.label_store(), &key, || match &key {
            // The scanner regenerates its coin view, which carries coin labels.
            LabelKey::OutPoint(outpoint) => scanner
                .try_update_coin_label(*outpoint, text.clone())
                .map_err(|e| format!("Label is not saved: {e}. Edit it again to retry.")),
            _ => edit_scanner_label(scanner, key.clone(), text.clone()),
        })
    }

    pub fn receive_kinds(&self) -> Vec<ReceiveKind> {
        vec![ReceiveKind {
            id: TAPROOT_KIND.into(),
            reusable: false,
        }]
    }

    pub fn receive_addresses(&self) -> Vec<ReceiveAddress> {
        let Some(inner) = &self.inner else {
            return Vec::new();
        };
        let descriptor = inner.account.descriptor();
        let (receive, _) = inner.account.scanner().generated_addresses();
        receive
            .into_iter()
            .filter(|entry| entry.index >= FIRST_RECEIVE_INDEX)
            .map(|entry| {
                let verify = verify_info(&descriptor, KeyChain::Receive, entry.index);
                ReceiveAddress {
                    kind: TAPROOT_KIND.into(),
                    address: entry.address.assume_checked().to_string(),
                    descriptor: verify.descriptor,
                    path: verify.path,
                }
            })
            .collect()
    }

    /// Through the scanner's locked store, so it runs beside the account's other readers.
    pub fn new_receive_address(&self, kind: &str) -> ReceiveAddressResult {
        if kind != TAPROOT_KIND {
            return services::address_failed(format!("Unknown address kind '{kind}'"));
        }
        let Some(inner) = &self.inner else {
            return services::address_failed(NOT_INITIALIZED.into());
        };
        if !matches!(self.chain_view(), Ok(None)) {
            return services::address_failed(CHAIN_RECEIVE_ONLY.into());
        }
        let address = match services::next_receive_address(inner.account.scanner()) {
            Ok(address) => address,
            Err(error) => return services::address_failed(error),
        };
        let verify = self.address_verify_info(&address);
        ReceiveAddressResult {
            is_ok: true,
            error: String::new(),
            address: ReceiveAddress {
                kind: kind.into(),
                address,
                descriptor: verify.descriptor,
                path: verify.path,
            },
        }
    }

    pub fn craft_transaction(&self, tx_template: TransactionTemplate) -> CraftOutcome {
        services::craft(tx_template, |template| self.simulate_transaction(template))
    }

    pub fn select_transaction_coins(&self, tx_template: TransactionTemplate) -> CraftOutcome {
        services::select(tx_template, |template| self.simulate_transaction(template))
    }

    pub fn finalize_transaction(&self, tx_template: TransactionTemplate) -> UnsignedPsbt {
        services::finalizable(&tx_template)
            .and_then(|()| {
                let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
                let chain = self.chain_view()?;
                let psbt = Self::unsigned_psbt(inner, chain.as_ref(), &tx_template)
                    .inspect_err(|error| log::error!("finalize_transaction: {error}"))?;
                PsbtV2::from_bitcoin_psbt(psbt)
                    .and_then(|v2| v2.serialize())
                    .map_err(|e| format!("{e:?}"))
            })
            .into()
    }

    pub fn broadcast_report(&self, transaction: &[u8]) -> BroadcastReport {
        let tx = match services::decode_transaction(transaction) {
            Ok(tx) => tx,
            Err(undelivered) => return BroadcastReport::undelivered(String::new(), undelivered),
        };
        let txid = tx.compute_txid().to_string();
        let Some(inner) = &self.inner else {
            return BroadcastReport::undelivered(
                txid,
                Undelivered::not_sent(crate::ffi::BackendErrorKind::Other, NOT_INITIALIZED),
            );
        };
        if !matches!(self.chain_view(), Ok(None)) {
            return BroadcastReport::undelivered(
                txid,
                Undelivered::not_sent(crate::ffi::BackendErrorKind::Other, CHAIN_BROADCAST_ONLY),
            );
        }
        if let Err(undelivered) = broadcast_via_electrum(
            &inner.config.electrum_url,
            inner.config.verify_certificate,
            &tx,
        ) {
            return BroadcastReport::undelivered(txid, undelivered);
        }
        // Reflect the spend locally so the spent coins drop from spendable at once.
        let scanner = inner.account.scanner();
        scanner.record_unconfirmed_spend(&tx);
        let mut warnings = Vec::new();
        let recorded = match scanner.coin_store().lock() {
            Ok(mut coins) => coins
                .tx_store_mut()
                .try_persist()
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(error) = recorded {
            warnings.push(format!("The transaction is not saved locally: {error}"));
        }
        if let Err(error) = self.mark_broadcast(tx.compute_txid()) {
            log::error!("broadcast saved PSBT: {error}");
            warnings.push(format!(
                "The saved transaction is not marked broadcast: {error}"
            ));
        }
        BroadcastReport::accepted(txid, warnings)
    }

    /// Marks the saved transaction of `txid` broadcast, and labels the addresses it pays with
    /// the descriptions given to its recipients.
    fn mark_broadcast(&self, txid: bitcoin::Txid) -> Result<(), String> {
        let (sent, error) = self.saved_store().and_then(|mut store| {
            let sent = store.broadcast(txid)?;
            Ok((sent, store.error()))
        })?;
        for recipient in sent
            .into_iter()
            .flat_map(|record| record.tx_template.outputs)
        {
            if recipient.label.is_empty() {
                continue;
            }
            let labelled = self.set_label(LabelKind::Address, recipient.address, recipient.label);
            if !labelled.is_ok {
                log::error!("label a recipient: {}", labelled.error);
            }
        }
        if error.is_empty() {
            Ok(())
        } else {
            Err(error)
        }
    }

    /// The chain view while the account syncs from its blockchain backend plugin, None
    /// while it syncs from its Electrum scanner. A view the account refused is an error.
    fn chain_view(&self) -> Result<Option<ChainView>, String> {
        match &*self
            .chain
            .lock()
            .map_err(|e| format!("Chain view lock failed: {e}"))?
        {
            None => Ok(None),
            Some(Ok(view)) => Ok(Some(view.clone())),
            Some(Err(error)) => Err(error.clone()),
        }
    }

    pub fn set_chain_view(&self, view: crate::ffi::ChainView) -> bool {
        let Some(inner) = &self.inner else {
            log::error!("set_chain_view: {NOT_INITIALIZED}");
            return false;
        };
        let parsed = ChainView::parse(view, &inner.account.scanner().descriptor());
        let accepted = parsed.is_ok();
        if let Err(error) = &parsed {
            log::error!("set_chain_view: {error}");
        }
        match self.chain.lock() {
            Ok(mut chain) => *chain = Some(parsed),
            Err(error) => {
                log::error!("set_chain_view: chain view lock failed: {error}");
                return false;
            }
        }
        accepted
    }

    pub fn clear_chain_view(&self) {
        match self.chain.lock() {
            Ok(mut chain) => *chain = None,
            Err(error) => log::error!("clear_chain_view: chain view lock failed: {error}"),
        }
    }

    pub fn next_chain_receive(&self, kind: &str) -> ChainReceive {
        let failed = |error: String| ChainReceive {
            is_ok: false,
            error,
            descriptor: 0,
            keychain: 0,
            index: 0,
            reveal: false,
        };
        if kind != TAPROOT_KIND {
            return failed(format!("Unknown address kind '{kind}'"));
        }
        let Some(inner) = &self.inner else {
            return failed(NOT_INITIALIZED.into());
        };
        let chain = match self.chain_view() {
            Ok(Some(chain)) => chain,
            Ok(None) => return failed(NO_CHAIN_VIEW.into()),
            Err(error) => return failed(error),
        };
        let handed_out = branch_tip(inner.account.scanner(), KeyChain::Receive);
        let index = chain
            .last_used(KeyChain::Receive)
            .max(handed_out)
            .map_or(FIRST_RECEIVE_INDEX, |last| last + 1);
        ChainReceive {
            is_ok: true,
            error: String::new(),
            descriptor: ACCOUNT_DESCRIPTOR,
            keychain: u32::from(KeyChain::Receive),
            index,
            reveal: !chain.watches(KeyChain::Receive, index),
        }
    }

    pub fn chain_change(&self, tx_template: TransactionTemplate, psbt: &[u8]) -> ChainChange {
        let failed = |error: String| ChainChange {
            is_ok: false,
            error,
            descriptor: 0,
            keychain: 0,
            index: 0,
            reveal: false,
        };
        let Some(inner) = &self.inner else {
            return failed(NOT_INITIALIZED.into());
        };
        let chain = match self.chain_view() {
            Ok(chain) => chain,
            Err(error) => return failed(error),
        };
        let psbt = match parse_unsigned_psbt(psbt) {
            Ok(psbt) => psbt,
            Err(error) => return failed(error),
        };
        let recipients = template_recipients(&tx_template, inner.config.network.into());
        let index = match change_index(inner.account.scanner(), chain.as_ref(), &psbt, &recipients)
        {
            Ok(index) => index,
            Err(error) => return failed(error),
        };
        ChainChange {
            is_ok: true,
            error: String::new(),
            descriptor: ACCOUNT_DESCRIPTOR,
            keychain: u32::from(KeyChain::Change),
            index: index.unwrap_or(0),
            reveal: chain
                .zip(index)
                .is_some_and(|(chain, index)| !chain.watches(KeyChain::Change, index)),
        }
    }

    pub fn take_chain_receive(&self, index: u32) -> ReceiveAddressResult {
        let Some(inner) = &self.inner else {
            return services::address_failed(NOT_INITIALIZED.into());
        };
        let chain = match self.chain_view() {
            Ok(Some(chain)) => chain,
            Ok(None) => return services::address_failed(NO_CHAIN_VIEW.into()),
            Err(error) => return services::address_failed(error),
        };
        let scanner = inner.account.scanner();
        // The chain may have used it meanwhile.
        if chain
            .last_used(KeyChain::Receive)
            .is_some_and(|used| index <= used)
        {
            return services::address_failed(format!(
                "The receive address {index} is used already: ask for a new one"
            ));
        }
        match advance_branch_tip(scanner, KeyChain::Receive, index) {
            Ok(true) => {}
            Ok(false) => {
                return services::address_failed(format!(
                    "The receive address {index} was handed out meanwhile: ask for a new one"
                ))
            }
            Err(e) => {
                return services::address_failed(format!("The receive address is not saved: {e}"))
            }
        }
        let verify = verify_info(&inner.account.descriptor(), KeyChain::Receive, index);
        ReceiveAddressResult {
            is_ok: true,
            error: String::new(),
            address: ReceiveAddress {
                kind: TAPROOT_KIND.into(),
                address: scanner.recv_at(index).to_string(),
                descriptor: verify.descriptor,
                path: verify.path,
            },
        }
    }

    pub fn record_broadcast(&self, txid: &str) -> BroadcastRecord {
        let parsed = match bitcoin::Txid::from_str(txid) {
            Ok(parsed) => parsed,
            Err(e) => {
                return BroadcastRecord {
                    save_error: format!("Invalid txid '{txid}': {e}"),
                    active: false,
                }
            }
        };
        let save_error = self.mark_broadcast(parsed).err().unwrap_or_default();
        if !save_error.is_empty() {
            log::error!("record_broadcast: {save_error}");
        }
        let active = self.active.lock().is_ok_and(|active| {
            active
                .as_ref()
                .and_then(|snapshot| deserialize_hex::<bitcoin::Transaction>(&snapshot.tx_hex).ok())
                .is_some_and(|tx| tx.compute_txid() == parsed)
        });
        BroadcastRecord { save_error, active }
    }

    pub fn backup(&self) -> AccountBackup {
        self.backup_with_backend(BackupBackend::default())
    }

    pub fn backup_with_backend(&self, backend: BackupBackend) -> AccountBackup {
        account_backup::backup_result(self.encrypted_backup(&backend))
    }

    /// The config, the indexes the account handed out, every label, RAM edits included, its
    /// transactions and its saved PSBTs.
    fn encrypted_backup(&self, backend: &BackupBackend) -> Result<(Vec<u8>, Vec<String>), String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let labels = self.labels();
        if !labels.is_ok {
            return Err(labels.error);
        }
        let (first_coin, last_height) = self.chain_heights();
        let scanner = inner.account.scanner();
        let state = AccountState {
            first_block: Some(account_backup::multikey_birth_block(
                &inner.config,
                first_coin,
            )),
            last_height,
            tips: vec![account_backup::scanner_tip(scanner)],
            labels: account_backup::labels_of(labels.labels),
            transactions: backup_state::scanner_transactions(scanner),
            psbts: self.saved_store()?.records().to_vec(),
        };
        account_backup::backup(&inner.config, backend, state)
    }

    /// The height of the account's first coin, and the one it is synced to: from its
    /// blockchain backend plugin, else its Electrum server's validated headers.
    fn chain_heights(&self) -> (Option<u32>, Option<u32>) {
        if let Ok(Some(view)) = self.chain_view() {
            return (view.first_height(), view.tip());
        }
        let Some(inner) = &self.inner else {
            return (None, None);
        };
        let scanner = inner.account.scanner();
        let entries = scanner.coins();
        let first_coin = crate::spending::funding_heights(
            entries.values().map(|entry| &entry.coin),
            &scanner.tx_history(),
        )
        .into_iter()
        .min();
        let tip = inner
            .account
            .header_store()
            .and_then(|headers| headers.chain_snapshot([]))
            .map(|snapshot| snapshot.height);
        (first_coin, tip)
    }

    /// Puts a backup's state in this account, freshly restored. Returns how many of its PSBTs
    /// are not saved: one the account cannot sign keeps no account from being restored.
    pub(crate) fn restore_state(&self, state: &RestoredState) -> Result<u32, String> {
        let inner = self.inner.as_ref().ok_or(NOT_INITIALIZED)?;
        let scanner = inner.account.scanner();
        account_backup::restore_scanner_tip(scanner, &state.tips)?;
        backup_state::restore_transactions(scanner, &state.transactions)?;
        account_backup::restore_labels(&state.labels, |kind, id, text| {
            self.set_label(kind, id, text)
        })?;
        Ok(account_backup::restore_psbts(&state.psbts, |psbt| {
            self.restore_psbt(psbt)
        }))
    }

    fn restore_psbt(&self, psbt: &BackupPsbt) -> Result<(), String> {
        match psbt {
            BackupPsbt::Saved(record) => self.saved_store()?.restore((**record).clone()),
            BackupPsbt::Foreign(bytes) => {
                let imported = self.imported_psbt(bytes)?;
                if imported.save_error.is_empty() {
                    Ok(())
                } else {
                    Err(imported.save_error)
                }
            }
        }
    }
}

/// The wallet's own history, without the saved transactions it only finalized or
/// broadcast.
fn wallet_history(history: Vec<RustTx>) -> Vec<RustTx> {
    history
        .into_iter()
        .filter(|tx| tx.status != "finalized" && tx.status != "broadcast")
        .collect()
}

/// The last change index registered, 0 when none is: the next PSBT pays change to the one
/// after, so change index 0 is never paid.
fn change_tip(scanner: &ElectrumScanner) -> u32 {
    branch_tip(scanner, KeyChain::Change).unwrap_or(0)
}

/// The last index of `keychain` the account handed out, None when it handed out none.
fn branch_tip(scanner: &ElectrumScanner, keychain: KeyChain) -> Option<u32> {
    generated(scanner.generated_addresses(), keychain)
        .last()
        .map(|entry| entry.index)
}

/// The addresses of `keychain` among the generated receive and change ones: none on a
/// custom branch, which the account does not have.
fn generated(
    (receive, change): (Vec<AddressEntry>, Vec<AddressEntry>),
    keychain: KeyChain,
) -> Vec<AddressEntry> {
    match keychain {
        KeyChain::Receive => receive,
        KeyChain::Change => change,
        KeyChain::Custom(_) => Vec::new(),
    }
}

/// Every spend path for the coins at `outpoints`: those of `chain` at its tip while the
/// account syncs from it, the Electrum scanner's at its validated tip otherwise.
fn spend_leaves(
    account: &BwkAccount,
    chain: Option<&ChainView>,
    outpoints: &[OutPoint],
) -> Result<Vec<MusigSpendLeaf>, String> {
    let leaves = match chain {
        None => account.spend_leaves(outpoints),
        Some(chain) => {
            let coins = outpoints
                .iter()
                .map(|outpoint| {
                    chain
                        .coin(outpoint)
                        .cloned()
                        .ok_or_else(|| format!("unknown coin {outpoint}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            account.spend_leaves_for(&coins, chain.tip())
        }
    };
    Ok(leaves
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(spend_leaf)
        .collect())
}

/// Where `leaf` stands for a coin confirmed at `height`, `leaf` read for that coin.
fn path_lock(
    leaf: &MusigSpendLeaf,
    taproot: bool,
    height: Option<u32>,
    tip: Option<u32>,
) -> MusigPathLock {
    // A script whose policy is not a list of paths may hold timelocks it does not tell.
    let untold = leaf.key_path && !taproot;
    let blocks = match (
        leaf.spendable,
        blocks_left(leaf.relative, leaf.absolute, height, tip),
    ) {
        _ if untold => None,
        (true, _) => Some(0),
        // Nothing left to wait for in blocks: its timelock is a time.
        (false, Some(0)) => None,
        (false, blocks) => blocks,
    };
    MusigPathLock {
        timelocked: leaf.relative != 0 || leaf.absolute != 0 || !leaf.spendable,
        known: blocks.is_some(),
        blocks: blocks.unwrap_or(0),
    }
}

/// Whether `leaf` is a path of a wsh() policy, which has no tap leaf to name it.
fn is_policy_leaf(leaf: &MusigSpendLeaf) -> bool {
    !leaf.key_path && leaf.leaf_hash.is_empty()
}

fn spend_path(leaf: &MusigSpendLeaf) -> Result<SpendPath, String> {
    if leaf.key_path {
        return Ok(SpendPath::KeyPath);
    }
    if is_policy_leaf(leaf) {
        return Ok(SpendPath::Policy(leaf.policy_index as usize));
    }
    TapLeafHash::from_str(&leaf.leaf_hash)
        .map(SpendPath::Leaf)
        .map_err(|e| format!("Invalid leaf hash '{}': {e}", leaf.leaf_hash))
}

/// The inputs of `tx` spending the account's coins: those of `chain` while it syncs from it,
/// the Electrum scanner's otherwise.
fn own_inputs(account: &BwkAccount, chain: Option<&ChainView>, tx: &Transaction) -> Vec<TxIn> {
    tx.input
        .iter()
        .filter(|input| match chain {
            Some(chain) => chain.coin(&input.previous_output).is_some(),
            None => account.scanner().get_coin(&input.previous_output).is_some(),
        })
        .cloned()
        .collect()
}

/// The position of the path of `leaf` in `leaves`.
fn position_of(leaves: &[MusigSpendLeaf], leaf: &MusigSpendLeaf) -> Result<usize, String> {
    let path = spend_path(leaf)?;
    leaves
        .iter()
        .position(|leaf| spend_path(leaf).is_ok_and(|found| found == path))
        .ok_or_else(|| PATH_UNAVAILABLE.to_string())
}

/// Whether two coins of the account take the same path: the same keys after the same
/// timelocks. The leaf hash changes with the coin.
fn same_path(a: &MusigSpendLeaf, b: &MusigSpendLeaf) -> bool {
    a.key_path == b.key_path
        && a.policy_index == b.policy_index
        && a.fingerprints == b.fingerprints
        && a.threshold == b.threshold
        && a.relative == b.relative
        && a.absolute == b.absolute
}

/// `paths`, the spend path of each coin, as the one of all of them and those of the coins that
/// take another one. The first is `common` while a coin takes it, else that of the first coin.
fn split_paths(
    paths: Vec<(OutPoint, MusigSpendLeaf)>,
    common: Option<&MusigSpendLeaf>,
) -> Option<(MusigSpendLeaf, Vec<MusigCoinPath>)> {
    let mut spend = paths
        .iter()
        .find(|(_, leaf)| common.is_some_and(|common| same_path(leaf, common)))
        .or(paths.first())?
        .1
        .clone();
    let mut coins = Vec::new();
    for (outpoint, leaf) in paths {
        if same_path(&leaf, &spend) {
            spend.spendable &= leaf.spendable;
        } else {
            coins.push(MusigCoinPath {
                outpoint: outpoint.to_string(),
                spend: leaf,
            });
        }
    }
    Some((spend, coins))
}

/// `spend` and the paths of `coin_paths`, each once.
fn distinct_paths<'a>(
    spend: &'a MusigSpendLeaf,
    coin_paths: &'a [MusigCoinPath],
) -> Vec<&'a MusigSpendLeaf> {
    let mut paths = vec![spend];
    for coin in coin_paths {
        if !paths.iter().any(|path| same_path(path, &coin.spend)) {
            paths.push(&coin.spend);
        }
    }
    paths
}

/// The keys of `spend` and `coin_paths`, each once.
fn signers_of(spend: &MusigSpendLeaf, coin_paths: &[MusigCoinPath]) -> Vec<String> {
    let mut signers = Vec::new();
    for path in distinct_paths(spend, coin_paths) {
        for signer in &path.fingerprints {
            if !signers.contains(signer) {
                signers.push(signer.clone());
            }
        }
    }
    signers
}

/// The signatures `spend` and `coin_paths` need, those of each path counted apart.
fn own_signatures_needed(spend: &MusigSpendLeaf, coin_paths: &[MusigCoinPath]) -> u32 {
    distinct_paths(spend, coin_paths)
        .iter()
        .map(|path| path.threshold)
        .sum()
}

/// The spend path of a draft: `previous`, that of the PSBT it replaces, while its coins have
/// it, else the first one they can take now, else the first one.
fn draft_path(
    leaves: Vec<MusigSpendLeaf>,
    previous: Option<MusigSpendLeaf>,
) -> Option<MusigSpendLeaf> {
    let spendable = |leaf: &&MusigSpendLeaf| leaf.spendable;
    leaves
        .iter()
        .filter(spendable)
        .find(|leaf| {
            previous
                .as_ref()
                .is_some_and(|previous| same_path(leaf, previous))
        })
        .or_else(|| leaves.iter().find(spendable))
        .or(leaves.first())
        .cloned()
}

/// What a PSBT built elsewhere tells of its transaction.
struct StatedPsbt {
    tx_template: TransactionTemplate,
    spend: MusigSpendLeaf,
    coin_paths: Vec<MusigCoinPath>,
    /// The PSBT, each input of the account restricted to its spend path.
    restricted: bitcoin::Psbt,
}

/// Reads `psbt`, which must spend at least one of the account's coins, each on one of its spend
/// paths, and tell its fee.
fn stated_psbt(
    inner: &MusigAccountInner,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
) -> Result<StatedPsbt, String> {
    let spent: Vec<_> = own_inputs(&inner.account, chain, &psbt.unsigned_tx)
        .iter()
        .map(|input| input.previous_output)
        .collect();
    if spent.is_empty() {
        return Err("The PSBT does not spend this account's coins".into());
    }
    let mut restricted = psbt.clone();
    let mut paths = Vec::new();
    for outpoint in &spent {
        let leaves = spend_leaves(&inner.account, chain, &[*outpoint])?;
        let (leaf, kept) = path_of_psbt(&inner.account, chain, &restricted, outpoint, leaves)
            .ok_or("The PSBT does not tell the one spend path of a coin of this account")?;
        paths.push((*outpoint, leaf));
        restricted = kept;
    }
    let (spend, coin_paths) = split_paths(paths, None).ok_or(PATH_UNAVAILABLE)?;
    let network: bitcoin::Network = inner.config.network.into();
    let change = change_scripts(inner.account.scanner(), chain);
    let outputs = psbt
        .unsigned_tx
        .output
        .iter()
        .filter(|output| !change.contains_key(&output.script_pubkey))
        .map(|output| {
            recipient_of(&output.script_pubkey, network)
                .map(|address| Output {
                    address,
                    amount: output.value.to_sat(),
                    label: String::new(),
                    max: false,
                })
                .ok_or_else(|| "The PSBT pays a script with no address".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let fee = psbt
        .fee()
        .map_err(|e| format!("Cannot read the PSBT fee: {e}"))?
        .to_sat();
    Ok(StatedPsbt {
        tx_template: TransactionTemplate {
            outputs,
            fee_rate: 0.0,
            fee,
            input_outpoints: spent.iter().map(ToString::to_string).collect(),
            external_inputs: Vec::new(),
        },
        spend,
        coin_paths,
        restricted,
    })
}

/// The one of `leaves`, those of the coin at `outpoint`, that `psbt`, built elsewhere, spends
/// it through, and `psbt` with this input restricted to it and its transaction as it is: the one it is restricted to already, else the one whose timelock
/// its transaction carries, or the one without timelock. Of several, the one already signed.
fn path_of_psbt(
    account: &BwkAccount,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
    outpoint: &OutPoint,
    leaves: Vec<MusigSpendLeaf>,
) -> Option<(MusigSpendLeaf, bitcoin::Psbt)> {
    let restricted: Vec<_> = leaves
        .into_iter()
        .filter_map(|leaf| {
            let mut restricted = psbt.clone();
            restrict_spend_path(account, chain, &mut restricted, outpoint, &leaf).ok()?;
            (restricted.unsigned_tx == psbt.unsigned_tx).then_some((leaf, restricted))
        })
        .collect();
    // An input that lost its scripts is the same whatever leaf it is restricted to.
    let has_script = psbt
        .unsigned_tx
        .input
        .iter()
        .zip(&psbt.inputs)
        .any(|(spent, input)| spent.previous_output == *outpoint && !input.tap_scripts.is_empty());
    // A wsh() input is the same whatever path it spends.
    if let Some(found) = restricted.iter().find(|(leaf, restricted)| {
        !is_policy_leaf(leaf) && (leaf.key_path || has_script) && restricted == psbt
    }) {
        return Some(found.clone());
    }
    let mut spending = psbt.unsigned_tx.clone();
    // Each input carries its own timelock.
    spending
        .input
        .retain(|input| input.previous_output == *outpoint);
    let mut fitting = paths_of_tx(&spending, restricted, |(leaf, _)| {
        (leaf.relative, leaf.absolute)
    });
    if fitting.len() > 1 {
        fitting.retain(|(leaf, restricted)| {
            let mut restricted = restricted.clone();
            for (input, spent) in restricted
                .inputs
                .iter_mut()
                .zip(&restricted.unsigned_tx.input)
            {
                if spent.previous_output != *outpoint {
                    forget_signers(input);
                }
            }
            leaf.fingerprints.iter().any(|fingerprint| {
                Fingerprint::from_str(fingerprint)
                    .is_ok_and(|signer| ordinary_signature_complete(&restricted, signer))
            })
        });
    }
    let found = fitting.pop()?;
    fitting.is_empty().then_some(found)
}

/// Keeps only the path of `leaf` in the input of `psbt` spending the coin at `outpoint`, of
/// `chain` while the account syncs from it, of the Electrum scanner otherwise. A path of a wsh()
/// policy only sets its timelocks: the script and its key origins are the same for all of them.
/// The locktime meets those the paths of the other inputs wrote.
fn restrict_spend_path(
    account: &BwkAccount,
    chain: Option<&ChainView>,
    psbt: &mut bitcoin::Psbt,
    outpoint: &OutPoint,
    leaf: &MusigSpendLeaf,
) -> Result<(), String> {
    let coin = match chain {
        Some(chain) => chain.coin(outpoint).cloned(),
        None => account.scanner().get_coin(outpoint),
    }
    .ok_or_else(|| format!("unknown coin {outpoint}"))?;
    let written = psbt.unsigned_tx.lock_time;
    account
        .restrict_spend_path_for(psbt, spend_path(leaf)?, &[coin])
        .map_err(|e| e.to_string())?;
    let lock_time = &mut psbt.unsigned_tx.lock_time;
    if written == LockTime::ZERO {
        return Ok(());
    }
    if !lock_time.is_same_unit(written) {
        return Err("a height and a date cannot both be waited for".into());
    }
    if lock_time.to_consensus_u32() < written.to_consensus_u32() {
        *lock_time = written;
    }
    Ok(())
}

/// A TxBuilder over the coins of `chain`, its change past the index the chain used or the
/// account registered last.
fn chain_tx_builder(inner: &MusigAccountInner, chain: &ChainView) -> TxBuilder {
    let scanner = inner.account.scanner();
    let change = ChangeRecipientProvider::new(scanner.descriptor(), scanner.network())
        .tip(chain.branch_tip(KeyChain::Change, change_tip(scanner)));
    TxBuilder::new(Box::new(change)).coin_source(chain.coin_source())
}

/// The coin `outpoint` of `chain` a template spends, refused unless it can be spent.
fn chain_input(chain: &ChainView, outpoint: &str) -> Result<Coin, TemplateError> {
    let parsed = parse_outpoint(outpoint)?;
    let coin = chain
        .coin(&parsed)
        .ok_or_else(|| TemplateError::CoinNotFound(outpoint.to_string()))?;
    if !chain.spendable(&parsed) {
        return Err(TemplateError::NotSpendable(outpoint.to_string()));
    }
    Ok(coin.clone())
}

/// The spending export of the coins of `chain`, their maturity read at its tip.
fn chain_spending_coins(
    chain: &ChainView,
    network: Network,
) -> Result<crate::spending::SpendCoins, String> {
    let coins = chain
        .fundings()
        .map(|(coin, funding)| {
            crate::spending::descriptor_coin(coin, network, &funding)
                .map(|export| with_spender(export, chain.spender(&coin.outpoint)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(crate::spending::SpendCoins {
        coins,
        // The backend reports only the height.
        tip: chain.tip().map(|height| RustChainTip {
            height,
            ..RustChainTip::default()
        }),
    })
}

/// The account's change scripts and their indexes: the scanner's change addresses and, while
/// the account syncs from `chain`, every index up to the last one the backend watches or the
/// next change index, whichever comes last, as a backend's used index can be past the
/// scanner's look-ahead.
fn change_scripts(
    scanner: &ElectrumScanner,
    chain: Option<&ChainView>,
) -> BTreeMap<ScriptBuf, u32> {
    let mut change: BTreeMap<_, _> = scanner
        .address_entries()
        .into_iter()
        .filter(|entry| matches!(entry.account, KeyChain::Change))
        .map(|entry| (entry.script(), entry.index))
        .collect();
    let Some(chain) = chain else {
        return change;
    };
    let next = chain
        .branch_tip(KeyChain::Change, change_tip(scanner))
        .saturating_add(1);
    let last = chain
        .last_watched(KeyChain::Change)
        .map_or(next, |watched| watched.max(next));
    let first = change
        .values()
        .max()
        .map_or(0, |index| index.saturating_add(1));
    for index in first..=last {
        change.insert(scanner.change_at(index).script_pubkey(), index);
    }
    change
}

/// The change index `psbt` pays to, found among the account's change scripts
/// (`change_scripts`) past the `recipients` scripts. None when it pays no change.
fn change_index(
    scanner: &ElectrumScanner,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
    recipients: &BTreeSet<ScriptBuf>,
) -> Result<Option<u32>, String> {
    let change = change_scripts(scanner, chain);
    let mut indices = psbt
        .unsigned_tx
        .output
        .iter()
        .filter(|output| !recipients.contains(&output.script_pubkey))
        .filter_map(|output| change.get(&output.script_pubkey).copied());
    let found = indices.next();
    if indices.next().is_some() {
        return Err("The transaction pays change to two addresses".into());
    }
    Ok(found)
}

/// The PSBT of `bytes`, a PSBTv2 serialization.
fn parse_unsigned_psbt(bytes: &[u8]) -> Result<bitcoin::Psbt, String> {
    crate::keys::psbt::parse_v2(bytes)
        .map_err(|e| format!("Invalid PSBT: {e}"))?
        .into_bitcoin_psbt()
        .map_err(|e| format!("Invalid PSBT: {e:?}"))
}

/// `psbt` as a prepared PsbtResult: its v0 and v2 serializations and its txid.
fn prepared_psbt(psbt: &bitcoin::Psbt) -> Result<PsbtResult, String> {
    let bytes_v2 = PsbtV2::from_bitcoin_psbt(psbt.clone())
        .and_then(|v2| v2.serialize())
        .map_err(|e| format!("{e:?}"))?;
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    Ok(PsbtResult::prepared(psbt.serialize(), bytes_v2, txid))
}

/// Refuses a PSBT that does not pay `tx_template`: each output pays one of its recipients
/// that recipient's amount (a MAX recipient whatever is left), or the account's change
/// (`change_scripts`), and every recipient is paid.
fn pays_template(
    scanner: &ElectrumScanner,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
    tx_template: &TransactionTemplate,
    network: bitcoin::Network,
) -> Result<(), String> {
    let mut unpaid = tx_template
        .outputs
        .iter()
        .map(|output| {
            parse_recipient(&output.address, network)
                .map(|address| {
                    (
                        address.script_pubkey(),
                        (!output.max).then_some(output.amount),
                    )
                })
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let change = change_scripts(scanner, chain);
    for output in &psbt.unsigned_tx.output {
        let value = output.value.to_sat();
        // An exact amount first, so a MAX recipient on the same script takes the rest.
        let paid = unpaid
            .iter()
            .position(|(script, amount)| *script == output.script_pubkey && *amount == Some(value))
            .or_else(|| {
                unpaid.iter().position(|(script, amount)| {
                    *script == output.script_pubkey && amount.is_none()
                })
            });
        match paid {
            Some(index) => {
                unpaid.swap_remove(index);
            }
            None if change.contains_key(&output.script_pubkey) => {}
            None => {
                return Err(format!(
                    "The transaction pays {value} sat to an output its template does not list: \
                     craft this transaction again"
                ))
            }
        }
    }
    if !unpaid.is_empty() {
        return Err(
            "The transaction does not pay every recipient of its template: craft this \
             transaction again"
                .into(),
        );
    }
    Ok(())
}

/// Refuses change that does not carry the derivation fields of its `index` (internal key,
/// key origins, tap tree, MuSig participants): a signer verifies the change from them.
fn carries_change_derivation(
    scanner: &ElectrumScanner,
    psbt: &bitcoin::Psbt,
    recipients: &BTreeSet<ScriptBuf>,
    index: u32,
) -> Result<(), String> {
    let derived = scanner
        .descriptor()
        .single_paths()
        .map_err(|e| e.to_string())?
        .get(1)
        .ok_or("The account has no change descriptor")?
        .derive_at(index)
        .map_err(|e| e.to_string())?;
    let (position, txout) = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, output)| {
            !recipients.contains(&output.script_pubkey)
                && derived.script_pubkey() == output.script_pubkey
        })
        .ok_or("The change output is not the change address it derives from")?;
    let mut expected = bitcoin::Psbt {
        unsigned_tx: bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![txout.clone()],
        },
        version: 0,
        xpub: Default::default(),
        proprietary: Default::default(),
        unknown: Default::default(),
        inputs: Vec::new(),
        outputs: vec![bitcoin::psbt::Output::default()],
    };
    bwk::bwk_descriptor::updater::update_output(&mut expected, 0, &derived)
        .map_err(|e| format!("The change derivation cannot be described: {e}"))?;
    if psbt.outputs.get(position) != expected.outputs.first() {
        return Err(format!(
            "The change output does not carry the derivation of change index {index}: craft \
             this transaction again"
        ));
    }
    Ok(())
}

/// Registers the change index of `psbt` durably. An index at or below the registered
/// tip is another adopted transaction's: this one must be crafted again.
fn register_change(
    scanner: &ElectrumScanner,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
    recipients: &BTreeSet<ScriptBuf>,
) -> Result<(), String> {
    let Some(index) = change_index(scanner, chain, psbt, recipients)? else {
        return Ok(());
    };
    carries_change_derivation(scanner, psbt, recipients, index)?;
    match advance_branch_tip(scanner, KeyChain::Change, index) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "The change address {index} is already used by another transaction: craft this \
             transaction again"
        )),
        Err(e) => Err(format!(
            "The change address is not saved: {e}. Craft this transaction again."
        )),
    }
}

/// Registers the change index of an imported `psbt` durably once it is past the
/// registered tip. One at or below it is kept as it is: the PSBT was built elsewhere,
/// on that address.
fn import_change(
    scanner: &ElectrumScanner,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
) -> Result<(), String> {
    let recipients = BTreeSet::new();
    let Some(index) = change_index(scanner, chain, psbt, &recipients)? else {
        return Ok(());
    };
    carries_change_derivation(scanner, psbt, &recipients, index)?;
    advance_branch_tip(scanner, KeyChain::Change, index)
        .map(|_| ())
        .map_err(|e| format!("The change address is not saved: {e}"))
}

/// Registers the last change index that `psbt`, made by a plugin, pays: durably once it is past
/// the registered tip, and whatever its outputs tell of their keys.
fn keep_change(
    scanner: &ElectrumScanner,
    chain: Option<&ChainView>,
    psbt: &bitcoin::Psbt,
) -> Result<(), String> {
    let change = change_scripts(scanner, chain);
    let paid = psbt
        .unsigned_tx
        .output
        .iter()
        .filter_map(|output| change.get(&output.script_pubkey).copied())
        .max();
    let Some(index) = paid else {
        return Ok(());
    };
    advance_branch_tip(scanner, KeyChain::Change, index)
        .map(|_| ())
        .map_err(|e| format!("The change address is not saved: {e}"))
}

/// Registers `index` of `keychain` durably when it is past the registered tip: false,
/// nothing written, when it is not.
fn advance_branch_tip(
    scanner: &ElectrumScanner,
    keychain: KeyChain,
    index: u32,
) -> Result<bool, String> {
    let mut coins = scanner.coin_store().lock().map_err(|e| e.to_string())?;
    let persisted = {
        let addresses = coins.address_store();
        let mut addresses = addresses.lock().map_err(|e| e.to_string())?;
        let tip = generated(addresses.get_generated_addresses(), keychain)
            .last()
            .map(|entry| entry.index);
        if tip.is_some_and(|tip| index <= tip) {
            return Ok(false);
        }
        match keychain {
            KeyChain::Receive => addresses.update_recv(index),
            KeyChain::Change => addresses.update_change(index),
            KeyChain::Custom(branch) => return Err(format!("The account has no branch {branch}")),
        }
        addresses.try_persist()
    };
    // The coin view follows the new address entries, as bwk's own change tip does.
    coins.generate();
    persisted.map(|()| true).map_err(|e| e.to_string())
}

/// The scripts `tx_template` pays: a recipient on one of the account's change addresses is
/// no change.
fn template_recipients(
    tx_template: &TransactionTemplate,
    network: bitcoin::Network,
) -> BTreeSet<ScriptBuf> {
    tx_template
        .outputs
        .iter()
        .filter_map(|output| parse_recipient(&output.address, network).ok())
        .map(|address| address.script_pubkey())
        .collect()
}

/// A recipient as a bitcoin address of `network`; a silent payment address is refused.
fn parse_recipient(
    address: &str,
    network: bitcoin::Network,
) -> Result<bitcoin::Address, TemplateError> {
    if let Ok(RecipientAddress::SpAddress(_)) = RecipientAddress::parse(address, network) {
        return Err(TemplateError::Address(
            address.to_string(),
            SP_RECIPIENT_UNSUPPORTED.to_string(),
        ));
    }
    bitcoin::Address::from_str(address)
        .and_then(|address| address.require_network(network))
        .map_err(|e| TemplateError::Address(address.to_string(), e.to_string()))
}

/// What IKeys::verifyAddress needs for the address at `keychain`/`index` of `descriptor`.
fn verify_info(descriptor: &Descriptor, keychain: KeyChain, index: u32) -> AddressVerifyInfo {
    AddressVerifyInfo {
        descriptor: descriptor.to_string(),
        path: format!("{}/{index}", u32::from(keychain)),
    }
}

fn spend_leaf(leaf: SpendLeaf) -> MusigSpendLeaf {
    let (key_path, leaf_hash, policy_index) = match leaf.path {
        SpendPath::KeyPath => (true, String::new(), 0),
        SpendPath::Leaf(leaf_hash) => (false, leaf_hash.to_string(), 0),
        SpendPath::Policy(index) => (false, String::new(), index as u32),
    };
    // bwk counts keys, a signer holding several of them signs once. All the signers of a
    // script that is not a threshold of keys are asked for.
    let signers = leaf.signers.len() as u32;
    MusigSpendLeaf {
        key_path,
        leaf_hash,
        policy_index,
        threshold: leaf.threshold.map_or(signers, |keys| keys.min(signers)),
        fingerprints: leaf.signers.iter().map(ToString::to_string).collect(),
        relative: u32::from(leaf.relative.unwrap_or(0)),
        absolute: leaf.absolute.unwrap_or(0),
        spendable: leaf.spendable,
        satisfaction_wu: leaf.satisfaction_wu,
    }
}

/// A hex PSBT v2 as the v0 PSBT bwk's account calls take.
pub(crate) fn decode_psbt(psbt_v2_hex: &str) -> Result<bitcoin::Psbt, String> {
    let bytes = hex::decode(psbt_v2_hex.trim()).map_err(|e| format!("Invalid PSBT hex: {e}"))?;
    let psbt = crate::keys::psbt::parse_v2(&bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;
    psbt.into_bitcoin_psbt()
        .map_err(|e| format!("Invalid PSBT: {e:?}"))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, str::FromStr, sync::Mutex};

    use bitcoin::{
        absolute::LockTime,
        bip32::{ChildNumber, DerivationPath, Xpriv, Xpub},
        consensus::encode::deserialize_hex,
        ecdsa,
        hashes::Hash,
        secp256k1::{Message, Secp256k1},
        sighash::{EcdsaSighashType, SighashCache},
        transaction::Version,
        Amount, OutPoint, Psbt, PublicKey, ScriptBuf, Transaction, TxIn, TxOut, Txid,
    };
    use bwk::{
        bwk_coin::CoinStatus,
        bwk_descriptor::descriptor::Descriptor,
        bwk_sign::hot_signer::HotSigner,
        bwk_tx::bwk_psbt::{Output as PsbtOutput, PsbtV2},
    };
    use temp_dir::TempDir;

    use crate::{
        account_backup::RestoredState,
        config::Config,
        ffi::{
            AccountLoadFailure, ChainOutput, ChainUsedIndex, ChainView, LabelKind,
            MusigAttemptSnapshot, MusigCoinPath, MusigRound, MusigSpendLeaf, Network, Output,
            RustExternalInput, SavedPsbtEntry, SavedPsbtImport, SpendAvailability,
            TransactionTemplate,
        },
        keys::bridge::usb_sign_payload,
        musig::{decode_psbt, MusigAccount},
        psbt_identity::parse_hex,
        sp_signing::tests::add_foreign_fields,
        state_crypt,
    };

    /// A regtest address of none of the test accounts (BIP-173).
    const EXTERNAL: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    /// The backend's tip: a coinbase confirmed at 120 is immature until 219.
    const CHAIN_TIP: u64 = 200;

    struct UnsavedAttempt {
        _directory: TempDir,
        account: MusigAccount,
        descriptor: Descriptor,
        signer: HotSigner,
        psbt: PsbtV2,
    }

    fn offline_account(config: Config) -> MusigAccount {
        MusigAccount {
            inner: Some(MusigAccount::new_inner_connected(config, false, 0).expect("account")),
            error: String::new(),
            failure: AccountLoadFailure::None,
            closed_saved_psbts: None,
            closed_name: None,
            pending_flush_error: String::new(),
            headers_start: 0,
            active: Mutex::new(None),
            chain: Mutex::new(None),
        }
    }

    fn unsaved_attempt() -> UnsavedAttempt {
        state_crypt::unlock_for_tests();
        let directory = TempDir::new().expect("isolated no-record account");
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(bitcoin::Network::Regtest, &[73; 32]).expect("master");
        let descriptor = format!(
            "tr([{}]{}/<0;1>/*)",
            master.fingerprint(&secp),
            Xpub::from_priv(&secp, &master)
        );
        let mut config = Config::new(
            format!("no_record_{}", std::process::id()),
            Network::Regtest,
            descriptor.clone(),
            String::new(),
            String::new(),
            None,
        );
        config.plugin_id = "musig".into();
        config.data_dir = directory.path().to_path_buf();
        let mut seeded = offline_account(config.clone());
        let backend = &mut seeded.inner.as_mut().expect("seed backend").account;
        let receive = backend.scanner_mut().new_recv_addr();
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([74; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: receive.script_pubkey(),
            }],
        };
        backend.scanner().record_unconfirmed_spend(&funding);
        assert!(
            seeded.shutdown_backend().is_empty(),
            "seed wallet state is durable"
        );
        drop(seeded);
        let mut account = offline_account(config);
        let outpoint = OutPoint::new(funding.compute_txid(), 0).to_string();
        let leaves = account.spend_leaves(vec![outpoint.clone()]);
        assert!(leaves.is_ok, "spend paths: {}", leaves.error);
        let recipient = account.new_addr();
        let template = TransactionTemplate {
            outputs: vec![Output {
                address: recipient,
                amount: 40_000,
                max: false,
                label: String::new(),
            }],
            fee: 1000,
            fee_rate: 0.0,
            input_outpoints: vec![outpoint],
            external_inputs: Vec::new(),
        };
        let psbt = account.finalize_transaction(template.clone());
        assert!(psbt.is_ok, "finalize: {}", psbt.error);
        let prepared =
            account.adopt_transaction(template, leaves.leaves[0].clone(), &[], &psbt.psbt);
        assert!(
            prepared.is_ok(),
            "prepared bytes: {}",
            prepared.get_psbt_error()
        );
        {
            let mut guard = account.active.lock().expect("active lock");
            let active = guard.as_mut().expect("prepared active attempt");
            active.record_id.clear();
            active.save_error = "Prepared transaction is not persisted".into();
        }
        let parsed = Descriptor::from_str(&descriptor).expect("descriptor");
        let psbt =
            PsbtV2::deserialize(&hex::decode(prepared.bytes_v2_hex()).expect("hex")).expect("PSBT");
        UnsavedAttempt {
            _directory: directory,
            account,
            descriptor: parsed,
            signer: HotSigner::new_from_xpriv(bitcoin::Network::Regtest, master),
            psbt,
        }
    }

    #[test]
    fn active_attempt_without_record_id_retains_signed_transaction() {
        let mut fixture = unsaved_attempt();
        fixture
            .signer
            .sign_v2(
                &mut fixture.psbt,
                fixture.descriptor.as_miniscript().expect("policy"),
            )
            .expect("ordinary signature");
        let snapshot = fixture
            .account
            .accept_signed_progress(&hex::encode(fixture.psbt.serialize().expect("signed PSBT")));
        assert!(
            snapshot.is_ok,
            "unsaved progress accepted: {}",
            snapshot.error
        );
        assert!(
            snapshot.record_id.is_empty(),
            "no fabricated saved record identity"
        );
        assert!(!snapshot.tx_hex.is_empty(), "unsaved progress can finalize");
        assert!(
            !snapshot.save_error.is_empty(),
            "unsaved finalized progress carries a warning"
        );
        assert_eq!(
            fixture.account.active_attempt().tx_hex,
            snapshot.tx_hex,
            "usable transaction remains in RAM"
        );
    }

    #[test]
    fn failed_reset_without_record_id_keeps_required_restart_fence() {
        let mut fixture = unsaved_attempt();
        fixture
            .signer
            .sign_v2(
                &mut fixture.psbt,
                fixture.descriptor.as_miniscript().expect("policy"),
            )
            .expect("real signature for the prepared transaction");
        let answer = hex::encode(fixture.psbt.serialize().expect("signed PSBT"));
        let required = fixture.account.require_active_restart();
        assert!(
            required.reset_pending && required.record_id.is_empty(),
            "restart required for an unsaved attempt"
        );
        let failed = fixture.account.reset_active_attempt();
        assert!(
            !failed.is_ok && failed.reset_pending,
            "failed reset without identity retains the fence: {}",
            failed.error
        );
        let current = fixture.account.active_attempt();
        assert!(
            current.reset_pending,
            "authoritative Rust fence remains set"
        );
        assert_eq!(
            current.save_error, required.save_error,
            "failed reset cannot erase the unsaved-progress warning"
        );
        let plan = fixture.account.active_signing_plan(0, Vec::new());
        assert!(!plan.is_ok, "Rust signing plan refuses the fenced attempt");
        assert_eq!(
            plan.error, "Active attempt requires reset",
            "plan refusal is independent of Qt"
        );
        let refused = fixture.account.accept_signed_progress(&answer);
        assert!(
            !refused.is_ok,
            "valid signed bytes cannot bypass the restart fence"
        );
        assert_eq!(
            refused.error, "Active attempt cannot accept signing progress",
            "acceptance is fenced before merge"
        );
        assert_eq!(
            fixture.account.active_attempt().psbt_v2_hex,
            required.psbt_v2_hex,
            "fenced attempt retains its original progress"
        );
        assert!(
            fixture.account.active_attempt().tx_hex.is_empty(),
            "fenced progress was not finalized"
        );
    }

    #[test]
    fn ordinary_p2pkh_readiness_uses_a_real_signed_psbt() {
        state_crypt::unlock_for_tests();
        let directory = TempDir::new().expect("isolated P2PKH account");
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(bitcoin::Network::Regtest, &[211; 32]).expect("master");
        let fingerprint = master.fingerprint(&secp);
        let descriptor = format!(
            "pkh([{fingerprint}]{}/<0;1>/*)",
            Xpub::from_priv(&secp, &master)
        );
        assert!(
            crate::musig::validate_musig_descriptor(descriptor.clone()).is_ok,
            "P2PKH descriptor is accepted"
        );
        let mut config = Config::new(
            format!("p2pkh_{}", std::process::id()),
            Network::Regtest,
            descriptor,
            String::new(),
            String::new(),
            None,
        );
        config.plugin_id = "musig".into();
        config.data_dir = directory.path().to_path_buf();
        let account = offline_account(config);
        let child = ChildNumber::from_normal_idx(0).expect("normal child");
        let path = DerivationPath::from(vec![child, child]);
        let key = master.derive_priv(&secp, &path).expect("spending key");
        let public = PublicKey::new(key.private_key.public_key(&secp));
        let output = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: bitcoin::ScriptBuf::new_p2pkh(&public.pubkey_hash()),
        };
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([212; 32]), 0),
                ..Default::default()
            }],
            output: vec![output.clone()],
        };
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(funding.compute_txid(), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: output.script_pubkey.clone(),
            }],
        };
        // bwk's builder rejects P2PKH inputs; provide a real legacy PSBT with its funding transaction.
        let mut psbt = Psbt::from_unsigned_tx(transaction).expect("legacy PSBT");
        psbt.inputs[0].non_witness_utxo = Some(funding);
        psbt.inputs[0].witness_utxo = Some(output.clone());
        psbt.inputs[0]
            .bip32_derivation
            .insert(public.inner, (fingerprint, path));
        crate::keys::ledger_nonces::start_attempt(&mut psbt).expect("attempt identity");
        let prepared = hex::encode(
            PsbtV2::from_bitcoin_psbt(psbt.clone())
                .expect("PSBT v2")
                .serialize()
                .expect("prepared bytes"),
        );
        *account.active.lock().expect("active lock") = Some(MusigAttemptSnapshot {
            is_ok: true,
            psbt_v2_hex: prepared,
            signers: vec![fingerprint.to_string()],
            save_error: "Prepared transaction is not persisted".into(),
            ..Default::default()
        });
        assert!(
            account.finalize_active_attempt().tx_hex.is_empty(),
            "unsigned legacy policy is not ready"
        );
        let hash = SighashCache::new(&psbt.unsigned_tx)
            .legacy_signature_hash(0, &output.script_pubkey, EcdsaSighashType::All.to_u32())
            .expect("legacy sighash");
        let message = Message::from_digest(hash.to_byte_array());
        let signature = secp.sign_ecdsa(&message, &key.private_key);
        secp.verify_ecdsa(&message, &signature, &public.inner)
            .expect("real ECDSA signature");
        psbt.inputs[0].partial_sigs.insert(
            public,
            ecdsa::Signature {
                signature,
                sighash_type: EcdsaSighashType::All,
            },
        );
        let answer = hex::encode(
            PsbtV2::from_bitcoin_psbt(psbt)
                .expect("signed v2")
                .serialize()
                .expect("signed bytes"),
        );
        let accepted = account.accept_signed_progress(&answer);
        assert!(
            accepted.is_ok && accepted.finalize_error.is_empty(),
            "legacy satisfaction: {} {}",
            accepted.error,
            accepted.finalize_error
        );
        assert!(
            !accepted.tx_hex.is_empty(),
            "accepted P2PKH signature finalizes without taproot progress fields"
        );
        let finalized: Transaction =
            deserialize_hex(&accepted.tx_hex).expect("finalized legacy transaction");
        assert!(
            !finalized.input[0].script_sig.is_empty() && finalized.input[0].witness.is_empty(),
            "actual P2PKH scriptSig satisfaction"
        );
    }

    /// The master key of `seed`.
    fn chain_master(seed: u8) -> Xpriv {
        Xpriv::new_master(bitcoin::Network::Regtest, &[seed; 32]).expect("master")
    }

    /// The `[fingerprint]xpub/<receive;change>/*` text of `seed`'s master key.
    fn chain_key(seed: u8, receive: u32) -> String {
        let secp = Secp256k1::new();
        let master = chain_master(seed);
        format!(
            "[{}]{}/<{receive};{}>/*",
            master.fingerprint(&secp),
            Xpub::from_priv(&secp, &master),
            receive + 1
        )
    }

    /// The seed of chain_account()'s one key.
    const CHAIN_SEED: u8 = 91;

    /// A Multikey account of one fresh key, no coin in its Electrum scanner.
    fn chain_account() -> (TempDir, MusigAccount) {
        chain_account_of(&format!("tr({})", chain_key(CHAIN_SEED, 0)))
    }

    /// A Multikey account of `descriptor`, no coin in its Electrum scanner.
    fn chain_account_of(descriptor: &str) -> (TempDir, MusigAccount) {
        state_crypt::unlock_for_tests();
        let directory = TempDir::new().expect("isolated chain account");
        let mut config = Config::new(
            format!("chain_view_{}", std::process::id()),
            Network::Regtest,
            descriptor.to_string(),
            String::new(),
            String::new(),
            None,
        );
        config.plugin_id = "musig".into();
        config.data_dir = directory.path().to_path_buf();
        let account = offline_account(config);
        (directory, account)
    }

    /// An output paying `account` at `keychain`/`index`, confirmed at `height`.
    fn chain_output(
        account: &MusigAccount,
        keychain: u32,
        index: u32,
        amount: u64,
        height: u64,
    ) -> ChainOutput {
        let scanner = account.inner.as_ref().expect("account").account.scanner();
        let address = if keychain == 0 {
            scanner.recv_at(index)
        } else {
            scanner.change_at(index)
        };
        ChainOutput {
            outpoint: OutPoint::new(
                Txid::from_byte_array([keychain as u8 * 16 + index as u8; 32]),
                1,
            )
            .to_string(),
            amount,
            script_pubkey: address.script_pubkey().to_bytes(),
            descriptor: 0,
            keychain,
            index,
            height,
            coinbase: false,
            spent_by: String::new(),
        }
    }

    /// What the test backend reports: a spendable receive coin at index 3, an immature
    /// coinbase at index 5 and a spent change coin at index 2.
    fn chain_view(account: &MusigAccount, gap_limit: u32) -> ChainView {
        let mut coinbase = chain_output(account, 0, 5, 50_000, 120);
        coinbase.coinbase = true;
        let mut spent = chain_output(account, 1, 2, 30_000, 110);
        spent.spent_by = Txid::from_byte_array([99; 32]).to_string();
        ChainView {
            outputs: vec![chain_output(account, 0, 3, 60_000, 150), coinbase, spent],
            used: vec![
                ChainUsedIndex {
                    descriptor: 0,
                    keychain: 0,
                    used: true,
                    last: 5,
                },
                ChainUsedIndex {
                    descriptor: 0,
                    keychain: 1,
                    used: true,
                    last: 2,
                },
            ],
            gap_limit,
            tip: CHAIN_TIP,
            has_tip: true,
        }
    }

    /// Signs the active attempt with the hot key of `seed` and hands the answer back.
    fn sign_active(account: &MusigAccount, seed: u8) -> MusigAttemptSnapshot {
        let mut psbt =
            PsbtV2::deserialize(&hex::decode(account.active_attempt().psbt_v2_hex).expect("hex"))
                .expect("PSBT");
        let descriptor = Descriptor::from_str(&account.descriptor()).expect("descriptor");
        HotSigner::new_from_xpriv(bitcoin::Network::Regtest, chain_master(seed))
            .sign_v2(&mut psbt, descriptor.as_miniscript().expect("policy"))
            .expect("hot signature");
        account.accept_signed_progress(&hex::encode(psbt.serialize().expect("signed PSBT")))
    }

    /// Adopts `unsigned`, the PSBT of `template`, on `spend`, signs it with the hot key of
    /// each of `seeds` in turn and hands each answer back: the transaction the last one
    /// finalizes, none before it.
    fn sign_adopted(
        account: &MusigAccount,
        template: TransactionTemplate,
        spend: MusigSpendLeaf,
        unsigned: &[u8],
        seeds: &[u8],
    ) -> Transaction {
        let prepared = account.adopt_transaction(template, spend, &[], unsigned);
        assert!(
            prepared.is_ok(),
            "the spend is adopted: {}",
            prepared.get_psbt_error()
        );
        let mut snapshot = account.active_attempt();
        for seed in seeds {
            assert!(
                snapshot.tx_hex.is_empty(),
                "nothing is finalized before the signature of key {seed}"
            );
            snapshot = sign_active(account, *seed);
            assert!(
                snapshot.is_ok && snapshot.finalize_error.is_empty(),
                "the signature is accepted: {} {}",
                snapshot.error,
                snapshot.finalize_error
            );
        }
        deserialize_hex(&snapshot.tx_hex).expect("finalized transaction")
    }

    fn payment(inputs: Vec<String>) -> TransactionTemplate {
        TransactionTemplate {
            outputs: vec![Output {
                address: EXTERNAL.into(),
                amount: 40_000,
                max: false,
                label: String::new(),
            }],
            fee: 0,
            fee_rate: 2.0,
            input_outpoints: inputs,
            external_inputs: Vec::new(),
        }
    }

    #[test]
    fn chain_view_crafts_and_finalizes_from_the_backend_outputs() {
        let (_directory, account) = chain_account();
        let view = chain_view(&account, 20);
        let spendable = view.outputs[0].clone();
        let coinbase = view.outputs[1].outpoint.clone();
        let spent = view.outputs[2].outpoint.clone();
        assert!(
            account.set_chain_view(view),
            "the backend's report is taken"
        );

        let selected = account.select_transaction_coins(payment(Vec::new()));
        assert!(selected.complete, "coin selection: {}", selected.error);
        assert_eq!(
            selected.transaction.input_outpoints,
            vec![spendable.outpoint.clone()],
            "selection picks the backend's spendable coin, neither the immature coinbase nor \
             the spent one"
        );
        let crafted = account.craft_transaction(selected.transaction.clone());
        assert!(crafted.complete, "craft: {}", crafted.error);
        for refused in [coinbase, spent] {
            let crafted = account.craft_transaction(payment(vec![refused.clone()]));
            assert!(
                !crafted.complete && crafted.error.contains(&refused),
                "{refused} cannot be spent: {}",
                crafted.error
            );
        }

        let unsigned = account.finalize_transaction(crafted.transaction.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let psbt = PsbtV2::deserialize(&unsigned.psbt)
            .expect("PSBTv2")
            .into_bitcoin_psbt()
            .expect("PSBT");
        assert_eq!(
            psbt.unsigned_tx.input[0].previous_output.to_string(),
            spendable.outpoint,
            "the input is the backend's outpoint"
        );
        assert_eq!(
            psbt.inputs[0].witness_utxo,
            Some(TxOut {
                value: Amount::from_sat(spendable.amount),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(spendable.script_pubkey.clone()),
            }),
            "the witness UTXO is the backend's amount and script"
        );
        let origins: Vec<String> = psbt.inputs[0]
            .tap_key_origins
            .values()
            .map(|(_, (_, path))| path.to_string())
            .collect();
        assert_eq!(
            origins,
            vec!["0/3".to_string()],
            "the input derives from receive index 3"
        );
        let change = account
            .inner
            .as_ref()
            .expect("account")
            .account
            .scanner()
            .change_at(3)
            .script_pubkey();
        assert!(
            psbt.unsigned_tx
                .output
                .iter()
                .any(|output| output.script_pubkey == change),
            "the change goes past the change index 2 the backend reports used"
        );

        let coins = account.spending_coins();
        assert!(coins.is_ok, "spending export: {}", coins.error);
        assert!(
            coins.has_tip && coins.tip.height == CHAIN_TIP as u32 && coins.tip.hash.is_empty(),
            "the export reads the backend's tip, which has no hash"
        );
        let availability: Vec<_> = coins
            .coins
            .iter()
            .map(|coin| (coin.outpoint.clone(), coin.variants[0].availability))
            .collect();
        assert!(
            availability.contains(&(spendable.outpoint.clone(), SpendAvailability::Available))
                && availability.contains(&(
                    chain_view(&account, 20).outputs[1].outpoint.clone(),
                    SpendAvailability::Immature
                )),
            "the coinbase is immature at the backend's tip: {availability:?}"
        );

        let leaves = account.spend_leaves(vec![spendable.outpoint.clone()]);
        assert!(leaves.is_ok, "spend paths: {}", leaves.error);
        assert!(
            leaves.leaves.len() == 1 && leaves.leaves[0].key_path && leaves.leaves[0].spendable,
            "the backend's coin spends through the key path: {:?}",
            leaves.leaves
        );
        let tx = sign_adopted(
            &account,
            crafted.transaction,
            leaves.leaves[0].clone(),
            &unsigned.psbt,
            &[CHAIN_SEED],
        );
        assert_eq!(
            tx.input[0].previous_output.to_string(),
            spendable.outpoint,
            "the finalized transaction spends the backend's coin"
        );
        assert_eq!(
            tx.input[0].witness.len(),
            1,
            "a key path spend: one signature"
        );

        account.clear_chain_view();
        let selected = account.select_transaction_coins(payment(Vec::new()));
        assert!(
            !selected.complete,
            "back on the Electrum scanner, which holds no coin, nothing pays"
        );
    }

    #[test]
    fn chain_view_spends_a_timelocked_leaf_at_the_backend_tip() {
        // Key 91 on the key path, key 92 after 10 blocks.
        let (_directory, account) = chain_account_of(&format!(
            "tr({},and_v(v:pk({}),older(10)))",
            chain_key(CHAIN_SEED, 0),
            chain_key(92, 2)
        ));
        let mut view = chain_view(&account, 20);
        let spendable = view.outputs[0].outpoint.clone();
        view.has_tip = false;
        assert!(account.set_chain_view(view), "report taken");
        let leaves = account.spend_leaves(vec![spendable.clone()]);
        assert!(leaves.is_ok, "spend paths: {}", leaves.error);
        assert!(
            leaves.leaves.len() == 2 && leaves.leaves[1].relative == 10,
            "the key path then the older(10) leaf: {:?}",
            leaves.leaves
        );
        assert!(
            !leaves.leaves[1].spendable,
            "with no tip from the backend the timelock is not met"
        );

        // Confirmed at 150, the backend at 200: older(10) is met.
        assert!(
            account.set_chain_view(chain_view(&account, 20)),
            "report taken"
        );
        let leaves = account.spend_leaves(vec![spendable.clone()]);
        let leaf = leaves.leaves[1].clone();
        assert!(leaf.spendable, "at the backend's tip the timelock is met");
        let template = payment(vec![spendable.clone()]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let tx = sign_adopted(&account, template, leaf, &unsigned.psbt, &[92]);
        assert_eq!(
            (
                tx.input[0].previous_output.to_string(),
                tx.input[0].sequence
            ),
            (spendable, bitcoin::Sequence::from_height(10)),
            "the finalized transaction spends the backend's coin after 10 blocks"
        );
        assert_eq!(
            tx.input[0].witness.len(),
            3,
            "a leaf spend: the signature, the leaf script and its control block"
        );
    }

    #[test]
    fn a_locked_path_is_signed_before_its_timelock_ends() {
        let (_directory, account) = chain_account_of(&format!(
            "tr({},and_v(v:pk({}),older(1000)))",
            chain_key(CHAIN_SEED, 0),
            chain_key(92, 2)
        ));
        let view = chain_view(&account, 20);
        let coin = view.outputs[0].outpoint.clone();
        assert!(account.set_chain_view(view), "report taken");
        let leaf = account.spend_leaves(vec![coin.clone()]).leaves[1].clone();
        assert!(!leaf.spendable, "older(1000) is not met 50 blocks on");
        let template = payment(vec![coin]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let tx = sign_adopted(&account, template, leaf, &unsigned.psbt, &[92]);
        assert_eq!(
            tx.input[0].sequence,
            bitcoin::Sequence::from_height(1000),
            "the signed transaction waits for the timelock"
        );
        assert_eq!(tx.input[0].witness.len(), 3, "it is a complete leaf spend");
    }

    /// The policy of a Liana wsh(): keys 91 and 92 now, two of 91, 92 and 93 after 10 blocks.
    fn liana_wsh() -> String {
        format!(
            "wsh(or_i(and_v(v:thresh(2,pkh({}),a:pkh({}),a:pkh({})),older(10)),and_v(v:pk({}),pk({}))))",
            chain_key(CHAIN_SEED, 2),
            chain_key(92, 2),
            chain_key(93, 0),
            chain_key(CHAIN_SEED, 0),
            chain_key(92, 0)
        )
    }

    /// The policy of a Liana tr(): key 91 now, two of 91, 92 and 93 after 10 blocks, key 94
    /// after 20.
    fn liana_tr() -> String {
        format!(
            "tr({},{{and_v(v:multi_a(2,{},{},{}),older(10)),and_v(v:pk({}),older(20))}})",
            chain_key(CHAIN_SEED, 0),
            chain_key(CHAIN_SEED, 2),
            chain_key(92, 0),
            chain_key(93, 0),
            chain_key(94, 0)
        )
    }

    /// An account of `descriptor` whose backend reports one coin, confirmed at 150, with its
    /// tip at `tip`.
    fn policy_account(descriptor: &str, tip: u64) -> (TempDir, MusigAccount, String) {
        let (directory, account) = chain_account_of(descriptor);
        let mut view = chain_view(&account, 20);
        view.tip = tip;
        let outpoint = view.outputs[0].outpoint.clone();
        assert!(account.set_chain_view(view), "report taken");
        (directory, account, outpoint)
    }

    /// The blocks left on each path of the coin at `outpoint`, None when not known, checked
    /// against what the spend paths say of it.
    fn blocks_left_of(account: &MusigAccount, outpoint: &str) -> Vec<Option<u32>> {
        let locks = account.coin_locks();
        assert!(locks.is_ok, "coin locks: {}", locks.error);
        let coin = locks
            .coins
            .iter()
            .find(|coin| coin.outpoint == outpoint)
            .expect("the coin is listed");
        let leaves = account.spend_leaves(vec![outpoint.to_string()]).leaves;
        assert_eq!(
            (locks.leaves.len(), coin.paths.len()),
            (leaves.len(), leaves.len()),
            "one lock per spend path"
        );
        for (leaf, lock) in leaves.iter().zip(&coin.paths) {
            assert!(
                !lock.known || leaf.spendable == (lock.blocks == 0),
                "{lock:?} agrees with {leaf:?}"
            );
        }
        coin.paths
            .iter()
            .map(|lock| lock.known.then_some(lock.blocks))
            .collect()
    }

    /// Every coin of `account` with what spends it.
    fn spenders_of(account: &MusigAccount) -> Vec<(String, String)> {
        let coins = account.spending_coins();
        assert!(coins.is_ok, "the coins are exported: {}", coins.error);
        coins
            .coins
            .into_iter()
            .map(|coin| (coin.outpoint, coin.spent_by))
            .collect()
    }

    #[test]
    fn spent_coins_name_their_spender_and_the_account_lists_its_transactions() {
        let (_directory, account) = chain_account();
        let scanner = account.inner.as_ref().expect("account").account.scanner();
        let transaction = |previous, script_pubkey, value| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: previous,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey,
            }],
        };
        let foreign = OutPoint::new(Txid::from_byte_array([44; 32]), 0);
        let funding = transaction(foreign, scanner.recv_at(0).script_pubkey(), 60_000);
        let coin = OutPoint::new(funding.compute_txid(), 0);
        scanner.record_unconfirmed_spend(&funding);
        assert_eq!(
            spenders_of(&account),
            [(coin.to_string(), String::new())],
            "nothing spends the coin"
        );
        let spend = transaction(coin, ScriptBuf::new_op_return([1]), 50_000);
        scanner.record_unconfirmed_spend(&spend);
        let spender = spend.compute_txid().to_string();
        assert_eq!(
            spenders_of(&account),
            [(coin.to_string(), spender.clone())],
            "an unconfirmed transaction spends it"
        );

        let ids = account.transaction_ids();
        assert!(ids.is_ok, "the transactions are listed: {}", ids.error);
        assert_eq!(
            ids.txids.iter().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([coin.txid.to_string(), spender.clone()]),
            "the funding and the spend"
        );
        let details =
            account.transactions(vec![spender, coin.txid.to_string(), "bad".into()], false);
        assert_eq!(details.len(), 3, "each request is answered");
        assert!(details[0].is_ok, "held: {}", details[0].error);
        assert_eq!(details[0].fee, 10_000, "the spent coin tells the fee");
        assert!(
            details[1].is_ok && !details[1].inputs[0].value_known && !details[1].fee_known,
            "an input of someone else is unknown, not an error: {}",
            details[1].error
        );
        assert!(!details[2].is_ok, "an invalid txid is refused");
    }

    #[test]
    fn a_backend_coin_names_the_spender_it_reports() {
        let (_directory, account) = chain_account();
        let view = chain_view(&account, 20);
        let expected: BTreeSet<_> = view
            .outputs
            .iter()
            .map(|output| (output.outpoint.clone(), output.spent_by.clone()))
            .collect();
        assert!(account.set_chain_view(view), "report taken");
        assert_eq!(
            spenders_of(&account).into_iter().collect::<BTreeSet<_>>(),
            expected,
            "as the backend reports them"
        );
    }

    #[test]
    fn coin_locks_count_the_blocks_left_on_each_path() {
        for (descriptor, tip, left) in [
            (liana_wsh(), 155, vec![Some(0), Some(4)]),
            (liana_wsh(), 158, vec![Some(0), Some(1)]),
            (liana_wsh(), 159, vec![Some(0), Some(0)]),
            (liana_tr(), 155, vec![Some(0), Some(4), Some(14)]),
            (liana_tr(), 159, vec![Some(0), Some(0), Some(10)]),
            (liana_tr(), 169, vec![Some(0), Some(0), Some(0)]),
        ] {
            let (_directory, account, coin) = policy_account(&descriptor, tip);
            assert_eq!(
                blocks_left_of(&account, &coin),
                left,
                "a coin at 150, the tip at {tip}, of {descriptor}"
            );
            let locks = account.coin_locks();
            assert_eq!(locks.coins.len(), 2, "the spent coin has no lock");
            assert!(
                locks.coins.iter().all(|coin| {
                    !coin.paths[0].timelocked && coin.paths[1..].iter().all(|path| path.timelocked)
                }),
                "every path but the primary one is timelocked: {:?}",
                locks.coins
            );
        }
    }

    #[test]
    fn coin_locks_are_unknown_without_the_heights_they_count_from() {
        let (_directory, account) = chain_account_of(&liana_wsh());
        let mut view = chain_view(&account, 20);
        let coin = view.outputs[0].outpoint.clone();
        view.outputs[0].height = 0;
        assert!(account.set_chain_view(view), "report taken");
        assert_eq!(
            blocks_left_of(&account, &coin),
            [Some(0), None],
            "the recovery timelock of an unconfirmed coin has not started"
        );
        let mut view = chain_view(&account, 20);
        view.has_tip = false;
        assert!(account.set_chain_view(view), "report taken");
        assert_eq!(
            blocks_left_of(&account, &coin),
            [Some(0), None],
            "nothing is counted without a tip"
        );
    }

    #[test]
    fn coin_locks_never_open_a_timelock_they_cannot_read() {
        let primary = chain_key(CHAIN_SEED, 0);
        let recovery = chain_key(92, 0);
        // older(4194305) waits 512 seconds.
        let (_directory, account, coin) = policy_account(
            &format!("tr({primary},and_v(v:pk({recovery}),older(4194305)))"),
            CHAIN_TIP,
        );
        assert_eq!(
            blocks_left_of(&account, &coin),
            [Some(0), None],
            "a timelock in seconds"
        );
        assert!(
            account.coin_locks().coins[0].paths[1].timelocked,
            "it is a timelock all the same"
        );
        let (_directory, account, coin) = policy_account(
            &format!("wsh(thresh(2,pk({primary}),s:pk({recovery}),sln:older(10)))"),
            155,
        );
        assert_eq!(
            blocks_left_of(&account, &coin),
            [None],
            "a policy that is not a list of paths"
        );
    }

    #[test]
    fn coin_locks_of_a_policy_without_timelock_are_open() {
        let (_directory, account, coin) =
            policy_account(&format!("tr({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
        assert_eq!(
            blocks_left_of(&account, &coin),
            [Some(0)],
            "the key path is open"
        );
        assert!(
            account
                .coin_locks()
                .coins
                .iter()
                .all(|coin| !coin.paths[0].timelocked),
            "it has no timelock"
        );
    }

    #[test]
    fn a_wsh_policy_spends_its_primary_path() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), 155);
        let leaves = account.spend_leaves(vec![coin.clone()]);
        assert!(leaves.is_ok, "spend paths: {}", leaves.error);
        assert_eq!(
            leaves
                .leaves
                .iter()
                .map(|leaf| (
                    leaf.threshold,
                    leaf.fingerprints.len(),
                    leaf.relative,
                    leaf.spendable
                ))
                .collect::<Vec<_>>(),
            [(2, 2, 0, true), (2, 3, 10, false)],
            "the primary path, then the recovery path its timelock still holds"
        );
        let template = payment(vec![coin]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let tx = sign_adopted(
            &account,
            template,
            leaves.leaves[0].clone(),
            &unsigned.psbt,
            &[CHAIN_SEED, 92],
        );
        assert!(
            !tx.input[0].sequence.is_relative_lock_time(),
            "the primary path has no timelock"
        );
    }

    #[test]
    fn the_description_of_a_recipient_labels_its_address_once_broadcast() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), 155);
        let leaf = account.spend_leaves(vec![coin.clone()]).leaves[0].clone();
        let mut template = payment(vec![coin]);
        template.outputs[0].label = "rent".into();
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let tx = sign_adopted(&account, template, leaf, &unsigned.psbt, &[CHAIN_SEED, 92]);
        let labels = || {
            account
                .labels()
                .labels
                .into_iter()
                .map(|label| (label.kind, label.id, label.text))
                .collect::<Vec<_>>()
        };
        assert_eq!(labels(), [], "a transaction not sent leaves no label");

        let recorded = account.record_broadcast(&tx.compute_txid().to_string());
        assert_eq!(recorded.save_error, "", "the broadcast is recorded");
        assert_eq!(
            labels(),
            [(LabelKind::Address, EXTERNAL.to_string(), "rent".into())],
            "the description is the address's label"
        );
    }

    /// An account of `descriptor` whose backend reports two coins of 60 000 sats, confirmed at
    /// 150, and a payment of both with its PSBT.
    fn two_coins(
        descriptor: &str,
    ) -> (
        TempDir,
        MusigAccount,
        [String; 2],
        TransactionTemplate,
        Vec<u8>,
    ) {
        let (directory, account) = chain_account_of(descriptor);
        let mut view = chain_view(&account, 20);
        view.outputs = vec![
            chain_output(&account, 0, 3, 60_000, 150),
            chain_output(&account, 0, 7, 60_000, 150),
        ];
        let coins = [0, 1].map(|index: usize| view.outputs[index].outpoint.clone());
        assert!(account.set_chain_view(view), "report taken");
        let template = payment(coins.to_vec());
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        (directory, account, coins, template, unsigned.psbt)
    }

    /// The path `path` of the coin at `outpoint`, as its own.
    fn coin_path(account: &MusigAccount, outpoint: &str, path: usize) -> MusigCoinPath {
        MusigCoinPath {
            outpoint: outpoint.to_string(),
            spend: account.spend_leaves(vec![outpoint.to_string()]).leaves[path].clone(),
        }
    }

    fn input_of<'a>(tx: &'a Transaction, outpoint: &str) -> &'a TxIn {
        tx.input
            .iter()
            .find(|input| input.previous_output.to_string() == outpoint)
            .expect("the coin is spent")
    }

    #[test]
    fn two_coins_take_each_their_own_path() {
        // The path of each coin, the keys that sign and what each leaves of the signatures.
        for (descriptor, paths, seeds, counts) in [
            (liana_wsh(), [0, 1], [CHAIN_SEED, 92], [(2, 4), (4, 4)]),
            (liana_tr(), [0, 2], [CHAIN_SEED, 94], [(1, 2), (2, 2)]),
            (liana_tr(), [2, 0], [CHAIN_SEED, 94], [(1, 2), (2, 2)]),
        ] {
            let (_directory, account, coins, template, unsigned) = two_coins(&descriptor);
            let spend = coin_path(&account, &coins[0], paths[0]).spend;
            let own = coin_path(&account, &coins[1], paths[1]);
            let locks = [spend.relative, own.spend.relative];
            let adopted = account.adopt_transaction(template, spend, &[own], &unsigned);
            assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
            assert_eq!(
                account.saved_psbts(false).entries[0]
                    .record
                    .coin_paths
                    .len(),
                1,
                "the path of the second coin is saved"
            );
            for (index, seed) in seeds.into_iter().enumerate() {
                let id = account.saved_psbts(false).entries[0].record.id.clone();
                assert!(account.clear_active_attempt(), "the session is closed");
                let reopened = account.activate_saved_psbt(&id);
                assert!(reopened.is_ok, "reopened: {}", reopened.error);
                assert!(
                    account.active_attempt().tx_hex.is_empty(),
                    "key {seed} still has to sign"
                );
                let signed = sign_active(&account, seed);
                assert!(
                    signed.is_ok && signed.finalize_error.is_empty(),
                    "the signature is accepted: {} {}",
                    signed.error,
                    signed.finalize_error
                );
                assert!(
                    signed.signers_done.contains(&fingerprint_of_seed(seed)),
                    "key {seed} has nothing left to sign"
                );
                let saved = account.saved_psbts(false).entries.remove(0);
                assert_eq!(
                    (saved.signatures_complete, saved.signatures_required),
                    counts[index],
                    "the signatures of both paths of {descriptor}"
                );
            }
            let tx: Transaction =
                deserialize_hex(&account.active_attempt().tx_hex).expect("finalized transaction");
            for (coin, lock) in coins.iter().zip(locks) {
                let sequence = input_of(&tx, coin).sequence;
                assert_eq!(
                    sequence
                        .to_relative_lock_time()
                        .map_or(0, |lock| lock.to_consensus_u32()),
                    lock,
                    "each input waits for the timelock of its own path"
                );
            }
        }
    }

    #[test]
    fn a_musig2_path_and_a_leaf_are_signed_together() {
        let descriptor = format!(
            "tr(musig({},{})/<0;1>/*,{{pk({}),pk({})}})",
            participant(CHAIN_SEED),
            participant(92),
            chain_key(CHAIN_SEED, 2),
            chain_key(93, 0)
        );
        let (_directory, account, coins, template, unsigned) = two_coins(&descriptor);
        let spend = coin_path(&account, &coins[0], 0).spend;
        let own = coin_path(&account, &coins[1], 2);
        let adopted = account.adopt_transaction(template, spend, &[own], &unsigned);
        assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
        let signers = [CHAIN_SEED, 92, 93].map(hot_signer);
        for signer in [&signers[0], &signers[1], &signers[0], &signers[1]] {
            let request = account.active_attempt().request_psbt_v2_hex;
            sign_request(&account, signer, &request, &descriptor);
        }
        let snapshot = account.active_attempt();
        assert!(
            snapshot.tx_hex.is_empty(),
            "the MuSig2 rounds over, the leaf still waits for its key"
        );
        assert_eq!(
            (
                snapshot.signers.len(),
                snapshot.signers_done.len(),
                snapshot.signatures_complete,
                snapshot.signatures_required
            ),
            (3, 2, 2, 3),
            "both cosigners are done"
        );
        let signed = sign_request(
            &account,
            &signers[2],
            &snapshot.request_psbt_v2_hex,
            &descriptor,
        );
        let tx: Transaction = deserialize_hex(&signed.tx_hex).expect("finalized transaction");
        assert_eq!(
            coins.map(|coin| input_of(&tx, &coin).witness.len()),
            [1, 3],
            "the first coin takes the key path, the second its leaf"
        );
    }

    #[test]
    fn the_locktime_meets_the_paths_of_both_coins_or_is_refused() {
        for (locks, locktime) in [
            ([150, 180], Some(180)),
            ([180, 150], Some(180)),
            ([150, 500_000_100], None),
        ] {
            let descriptor = format!(
                "tr({},{{and_v(v:pk({}),after({})),and_v(v:pk({}),after({}))}})",
                chain_key(CHAIN_SEED, 0),
                chain_key(92, 0),
                locks[0],
                chain_key(93, 0),
                locks[1]
            );
            let (_directory, account, coins, template, unsigned) = two_coins(&descriptor);
            let spend = coin_path(&account, &coins[0], 1).spend;
            let own = coin_path(&account, &coins[1], 2);
            let exported = account.export_transaction(template, spend, &[own], &unsigned);
            assert_eq!(
                exported.is_ok(),
                locktime.is_some(),
                "after({}) with after({}): {}",
                locks[0],
                locks[1],
                exported.get_psbt_error()
            );
            if let Some(locktime) = locktime {
                let psbt = decode_psbt(&exported.bytes_v2_hex()).expect("exported PSBT");
                assert_eq!(
                    psbt.unsigned_tx.lock_time.to_consensus_u32(),
                    locktime,
                    "the highest of {locks:?}"
                );
            }
        }
    }

    #[test]
    fn a_path_every_coin_takes_is_no_path_of_its_own() {
        let (_directory, account, coins, template, unsigned) = two_coins(&liana_tr());
        let spend = coin_path(&account, &coins[0], 0).spend;
        let other = MusigCoinPath {
            outpoint: OutPoint::null().to_string(),
            spend: spend.clone(),
        };
        let refused =
            account.adopt_transaction(template.clone(), spend.clone(), &[other], &unsigned);
        assert!(
            refused.get_psbt_error().contains("does not spend"),
            "a coin not spent has no path: {}",
            refused.get_psbt_error()
        );
        let paths = [0, 1].map(|index: usize| coin_path(&account, &coins[index], 2));
        let adopted = account.adopt_transaction(template, spend, &paths, &unsigned);
        assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
        let record = account.saved_psbts(false).entries.remove(0).record;
        assert_eq!(
            (record.spend.relative, record.coin_paths.len()),
            (20, 0),
            "the path both coins take is the transaction's"
        );
    }

    #[test]
    fn a_psbt_on_two_paths_is_imported_with_the_path_of_each_coin() {
        for (descriptor, path) in [(liana_tr(), 1), (liana_wsh(), 1)] {
            let (_directory, account, coins, template, unsigned) = two_coins(&descriptor);
            let spend = coin_path(&account, &coins[0], 0).spend;
            let own = coin_path(&account, &coins[1], path);
            let exported = account.export_transaction(template, spend, &[own], &unsigned);
            assert!(exported.is_ok(), "export: {}", exported.get_psbt_error());
            let (_other_directory, cosigner, ..) = two_coins(&descriptor);
            let bytes = hex::decode(exported.bytes_v2_hex()).expect("hex");
            let imported = cosigner.import_psbt(&bytes);
            assert!(imported.is_ok, "import: {}", imported.error);
            let record = cosigner.saved_psbts(false).entries.remove(0).record;
            let relative = |outpoint: &String| {
                record
                    .coin_paths
                    .iter()
                    .find(|coin| coin.outpoint == *outpoint)
                    .map_or(record.spend.relative, |coin| coin.spend.relative)
            };
            assert_eq!(
                (relative(&coins[0]), relative(&coins[1])),
                (0, 10),
                "each coin of {descriptor} keeps its path"
            );
        }
    }

    /// The coin of 60 000 sats an account of `descriptor` received at index 7, confirmed at
    /// 150, spent by its path `path`.
    fn external_coin(descriptor: &str, path: usize) -> RustExternalInput {
        let (_directory, account) = chain_account_of(descriptor);
        let mut view = chain_view(&account, 20);
        view.outputs = vec![chain_output(&account, 0, 7, 60_000, 150)];
        assert!(account.set_chain_view(view), "report taken");
        let coins = account.spending_coins();
        assert!(coins.is_ok, "exported coin: {}", coins.error);
        RustExternalInput {
            outpoint: coins.coins[0].outpoint.clone(),
            amount: coins.coins[0].value,
            account: "other".into(),
            variant: coins.coins[0].variants[path].clone(),
            registrations: Vec::new(),
        }
    }

    /// `payment` spending `external` next to the account's coins `inputs`.
    fn joint_payment(inputs: Vec<String>, external: RustExternalInput) -> TransactionTemplate {
        TransactionTemplate {
            external_inputs: vec![external],
            ..payment(inputs)
        }
    }

    #[test]
    fn a_coin_of_another_account_is_spent_as_its_account_exports_it() {
        let single = format!("tr({})", chain_key(93, 0));
        let leaf = format!("tr({},pk({}))", chain_key(93, 0), chain_key(94, 0));
        for (descriptor, path) in [(single, 0), (leaf, 1), (liana_wsh(), 0), (liana_wsh(), 3)] {
            let (_directory, account, coin) =
                policy_account(&format!("tr({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
            let external = external_coin(&descriptor, path);
            let template = joint_payment(vec![coin.clone()], external.clone());
            let crafted = account.craft_transaction(template);
            assert!(
                crafted.complete,
                "craft with {descriptor}: {}",
                crafted.error
            );
            assert_eq!(
                crafted.transaction.input_outpoints,
                [coin.clone()],
                "the other account's coin is no coin of this one"
            );
            let unsigned = account.finalize_transaction(crafted.transaction.clone());
            assert!(unsigned.is_ok, "build: {}", unsigned.error);
            let psbt = PsbtV2::deserialize(&unsigned.psbt).expect("PSBT");
            let exported = PsbtV2::deserialize(
                &hex::decode(&external.variant.psbt_v2_hex).expect("exported hex"),
            )
            .expect("exported input");
            assert_eq!(psbt.inputs.len(), 2, "both coins are spent");
            let input = psbt
                .inputs
                .iter()
                .find(|input| input.previous_output.to_string() == external.outpoint)
                .expect("the other account's coin");
            assert_eq!(
                input.psbt, exported.inputs[0].psbt,
                "the input of {descriptor} is the exported one"
            );
            assert_eq!(
                input.sequence.to_consensus_u32(),
                if external.variant.relative_lock.value == 0 {
                    0xffff_fffd
                } else {
                    external.variant.relative_lock.value
                },
                "the timelock of path {path} is written in its input"
            );
            let spend = account.spend_leaves(vec![coin]).leaves[0].clone();
            let exported =
                account.export_transaction(crafted.transaction, spend, &[], &unsigned.psbt);
            assert!(
                exported.is_ok(),
                "the account takes the transaction: {}",
                exported.get_psbt_error()
            );
        }
    }

    /// Adopts the transaction spending `coin`, a coin of `account`, next to `external`.
    fn adopt_joint(account: &MusigAccount, coin: String, external: RustExternalInput) {
        let crafted = account.craft_transaction(joint_payment(vec![coin.clone()], external));
        assert!(crafted.complete, "craft: {}", crafted.error);
        let unsigned = account.finalize_transaction(crafted.transaction.clone());
        assert!(unsigned.is_ok, "build: {}", unsigned.error);
        let spend = account.spend_leaves(vec![coin]).leaves[0].clone();
        let adopted = account.adopt_transaction(crafted.transaction, spend, &[], &unsigned.psbt);
        assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
    }

    /// Signs `request` for the wallet of `descriptor` with `signer`, and hands the answer to
    /// the active attempt.
    fn sign_request(
        account: &MusigAccount,
        signer: &HotSigner,
        request: &str,
        descriptor: &str,
    ) -> MusigAttemptSnapshot {
        let mut psbt = PsbtV2::deserialize(&hex::decode(request).expect("hex")).expect("PSBT");
        let descriptor = Descriptor::from_str(descriptor).expect("descriptor");
        signer
            .sign_v2(&mut psbt, descriptor.as_miniscript().expect("policy"))
            .expect("hot signature");
        let accepted =
            account.accept_signed_progress(&hex::encode(psbt.serialize().expect("signed PSBT")));
        assert!(
            accepted.is_ok && accepted.finalize_error.is_empty(),
            "the signature is accepted: {} {}",
            accepted.error,
            accepted.finalize_error
        );
        accepted
    }

    fn hot_signer(seed: u8) -> HotSigner {
        HotSigner::new_from_xpriv(bitcoin::Network::Regtest, chain_master(seed))
    }

    fn fingerprint_of_seed(seed: u8) -> String {
        chain_master(seed)
            .fingerprint(&Secp256k1::new())
            .to_string()
    }

    #[test]
    fn each_wallet_of_a_transaction_is_signed_by_its_own_keys() {
        let own = format!("tr({})", chain_key(CHAIN_SEED, 0));
        let single = format!("tr({})", chain_key(93, 0));
        let leaf = format!("tr({},pk({}))", chain_key(93, 0), chain_key(94, 0));
        // The last one shares its first key with the account. Its primary path comes after the
        // three pairs of keys of its recovery path, as they are written in the script.
        for (descriptor, path, seeds) in [
            (single, 0, vec![93]),
            (leaf, 1, vec![94]),
            (liana_wsh(), 3, vec![CHAIN_SEED, 92]),
        ] {
            let (_directory, account, coin) = policy_account(&own, CHAIN_TIP);
            let external = external_coin(&descriptor, path);
            let mut signers: Vec<_> = external_signers(&external);
            signers.sort();
            let mut expected: Vec<_> = seeds
                .iter()
                .map(|seed| fingerprint_of_seed(*seed))
                .collect();
            expected.sort();
            assert_eq!(signers, expected, "the keys of the path of {descriptor}");

            adopt_joint(&account, coin, external);
            let mut snapshot = account.active_attempt();
            assert_eq!(
                (snapshot.signers.clone(), snapshot.external_wallets.len()),
                (vec![fingerprint_of_seed(CHAIN_SEED)], 1),
                "one group of signers per wallet"
            );
            let own_signer = hot_signer(CHAIN_SEED);
            let own_signed = || account.saved_psbts(true).entries[0].own_signed;
            assert!(!own_signed(), "the account's coin is not signed yet");
            snapshot = sign_request(&account, &own_signer, &snapshot.request_psbt_v2_hex, &own);
            for (index, seed) in seeds.iter().enumerate() {
                assert!(
                    own_signed(),
                    "the account's part is done while the other wallet has {index} signatures"
                );
                assert!(
                    snapshot.tx_hex.is_empty(),
                    "nothing is finalized before the signature of key {seed}"
                );
                assert_eq!(
                    snapshot.external_wallets[0].signers_done.len(),
                    index,
                    "a signature for the account is none for the other wallet"
                );
                let request = snapshot.external_wallets[0].psbt_v2_hex.clone();
                snapshot = sign_request(&account, &hot_signer(*seed), &request, &descriptor);
            }
            let tx: Transaction = deserialize_hex(&snapshot.tx_hex).expect("finalized transaction");
            assert!(
                tx.input.len() == 2 && tx.input.iter().all(|input| !input.witness.is_empty()),
                "both inputs of {descriptor} are signed"
            );
            let saved = account.saved_psbts(true).entries.remove(0);
            assert_eq!(
                (saved.signatures_complete, saved.signatures_required),
                (seeds.len() as u32 + 1, seeds.len() as u32 + 1),
                "the saved PSBT counts the signatures of both wallets"
            );
        }
    }

    #[test]
    fn a_signed_transaction_waits_for_the_preimage_of_a_path() {
        use bitcoin::hashes::{sha256, Hash};
        let own = format!("tr({})", chain_key(CHAIN_SEED, 0));
        let preimage = vec![9; 32];
        let hash = sha256::Hash::hash(&preimage);
        let descriptor = format!("wsh(and_v(v:pk({}),sha256({hash})))", chain_key(93, 0));
        let (_directory, account, coin) = policy_account(&own, CHAIN_TIP);
        let external = external_coin(&descriptor, 0);
        let outpoint = external.outpoint.clone();
        assert_eq!(
            external.variant.required_preimages,
            [format!("sha256:{hash}")],
            "the path tells the preimage it needs"
        );
        adopt_joint(&account, coin, external);
        let request = account.active_attempt().request_psbt_v2_hex;
        sign_request(&account, &hot_signer(CHAIN_SEED), &request, &own);
        let request = account.active_attempt().external_wallets[0]
            .psbt_v2_hex
            .clone();
        let signed = sign_request(&account, &hot_signer(93), &request, &descriptor);
        assert!(
            signed.tx_hex.is_empty() && !signed.external_wallets[0].preimages[0].known,
            "signed, the transaction waits for the preimage"
        );
        assert_eq!(
            signed.external_wallets[0].signers_done,
            [fingerprint_of_seed(93)],
            "the key has nothing left to sign"
        );

        let with_preimage = |preimage: &[u8]| {
            let bytes = hex::decode(&signed.psbt_v2_hex).expect("hex");
            let mut psbt = PsbtV2::deserialize(&bytes).expect("PSBT");
            let input = psbt
                .inputs
                .iter_mut()
                .find(|input| input.previous_output.to_string() == outpoint)
                .expect("the other account's coin");
            input
                .psbt
                .sha256_preimages
                .insert(sha256::Hash::hash(preimage), preimage.to_vec());
            hex::encode(psbt.serialize().expect("PSBT with a preimage"))
        };
        let other = account.accept_signed_progress(&with_preimage(&[8; 32]));
        assert!(
            other.is_ok && other.psbt_v2_hex == signed.psbt_v2_hex,
            "the preimage of a hash the script does not check is left out: {}",
            other.error
        );
        let merged = account.merge_psbt(
            &account.active_attempt().record_id,
            &hex::decode(with_preimage(&preimage)).expect("hex"),
        );
        assert!(merged.is_ok, "the preimage is merged: {}", merged.error);
        let tx: Transaction =
            deserialize_hex(&account.active_attempt().tx_hex).expect("finalized transaction");
        assert!(
            tx.input
                .iter()
                .any(|input| input.witness.iter().any(|item| item == preimage)),
            "the preimage is in the witness"
        );
    }

    fn external_signers(external: &RustExternalInput) -> Vec<String> {
        crate::coordination::variant_signers(&external.variant)
            .expect("signers of the path")
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The master xpub of `seed` as a musig() participant.
    fn participant(seed: u8) -> String {
        let secp = Secp256k1::new();
        let master = chain_master(seed);
        format!(
            "[{}]{}",
            master.fingerprint(&secp),
            Xpub::from_priv(&secp, &master)
        )
    }

    #[test]
    fn two_musig2_wallets_go_through_their_rounds_apart() {
        let policy = |first: u8, second: u8| {
            format!(
                "tr(musig({},{})/<0;1>/*)",
                participant(first),
                participant(second)
            )
        };
        let (own, other) = (policy(CHAIN_SEED, 92), policy(CHAIN_SEED, 93));
        let (_directory, account, coin) = policy_account(&own, CHAIN_TIP);
        adopt_joint(&account, coin, external_coin(&other, 0));

        // Each signer keeps its nonces from the first round to the second.
        let signers = [CHAIN_SEED, 92, 93].map(hot_signer);
        for _ in 0..2 {
            for signer in &signers[..2] {
                let request = account.active_attempt().request_psbt_v2_hex;
                sign_request(&account, signer, &request, &own);
            }
        }
        let snapshot = account.active_attempt();
        assert!(
            account.round_status(&snapshot.psbt_v2_hex).round == MusigRound::Ready
                && snapshot.external_wallets[0].round.round == MusigRound::Nonces,
            "the account signed while the other wallet has no nonce yet"
        );
        assert!(
            snapshot.tx_hex.is_empty(),
            "nothing is finalized for one wallet alone"
        );
        for _ in 0..2 {
            for signer in [&signers[0], &signers[2]] {
                let request = account.active_attempt().external_wallets[0]
                    .psbt_v2_hex
                    .clone();
                sign_request(&account, signer, &request, &other);
            }
        }
        let tx: Transaction = deserialize_hex(&account.active_attempt().tx_hex)
            .expect("the MuSig2 signatures of both wallets are aggregated");
        assert!(
            tx.input.iter().all(|input| input.witness.len() == 1),
            "both inputs are spent on their key path"
        );
    }

    #[test]
    fn two_coins_of_another_wallet_are_signed_each_on_its_own_path() {
        let own = format!("tr({})", chain_key(CHAIN_SEED, 0));
        let other = format!(
            "tr(musig({},{})/<0;1>/*,{{pk({}),pk({})}})",
            participant(93),
            participant(94),
            // A participant key signs nothing on its own.
            chain_key(93, 2),
            chain_key(95, 0)
        );
        let (_directory, account, coin) = policy_account(&own, CHAIN_TIP);
        let (_lender_directory, lender) = chain_account_of(&other);
        let mut view = chain_view(&lender, 20);
        view.outputs = vec![
            chain_output(&lender, 0, 7, 60_000, 150),
            chain_output(&lender, 0, 8, 60_000, 150),
            chain_output(&lender, 0, 9, 60_000, 150),
        ];
        assert!(lender.set_chain_view(view), "report taken");
        let coins = lender.spending_coins().coins;
        // The key path, then each leaf.
        let mut template = payment(vec![coin.clone()]);
        template.external_inputs = coins
            .iter()
            .enumerate()
            .map(|(path, coin)| RustExternalInput {
                outpoint: coin.outpoint.clone(),
                amount: coin.value,
                account: "other".into(),
                variant: coin.variants[path].clone(),
                registrations: Vec::new(),
            })
            .collect();
        let crafted = account.craft_transaction(template);
        assert!(crafted.complete, "craft: {}", crafted.error);
        let unsigned = account.finalize_transaction(crafted.transaction.clone());
        let spend = account.spend_leaves(vec![coin]).leaves[0].clone();
        let adopted = account.adopt_transaction(crafted.transaction, spend, &[], &unsigned.psbt);
        assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
        assert_eq!(
            account.active_attempt().external_wallets.len(),
            1,
            "the coins of one wallet are signed together"
        );
        let request = account.active_attempt().request_psbt_v2_hex;
        sign_request(&account, &hot_signer(CHAIN_SEED), &request, &own);

        let signers = [93, 94, 95].map(hot_signer);
        let sign = |signer: &HotSigner| {
            let request = account.active_attempt().external_wallets[0]
                .psbt_v2_hex
                .clone();
            sign_request(&account, signer, &request, &other).external_wallets[0]
                .signers_done
                .clone()
        };
        for cosigner in &signers[..2] {
            assert_eq!(
                sign(cosigner),
                Vec::<String>::new(),
                "a nonce signs nothing"
            );
        }
        assert_eq!(
            sign(&signers[0]),
            [fingerprint_of_seed(93)],
            "it signed the key path with its nonce and its own leaf"
        );
        sign(&signers[1]);
        let snapshot = account.active_attempt();
        assert!(
            snapshot.tx_hex.is_empty() && snapshot.finalize_error.is_empty(),
            "the MuSig2 rounds over, a leaf still waits for its key: {}",
            snapshot.finalize_error
        );
        assert_eq!(
            snapshot.external_wallets[0].signers_done.len(),
            2,
            "only the key of the last leaf is left"
        );
        sign(&signers[2]);
        let tx: Transaction =
            deserialize_hex(&account.active_attempt().tx_hex).expect("finalized transaction");
        let mut witnesses: Vec<_> = tx.input.iter().map(|input| input.witness.len()).collect();
        witnesses.sort();
        assert_eq!(
            witnesses,
            [1, 1, 3, 3],
            "the account's coin and the first one take their key path, the others a leaf"
        );
    }

    #[test]
    fn a_wallet_is_asked_to_sign_its_own_inputs_only() {
        let (_directory, account, coin) =
            policy_account(&format!("tr({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
        let external = external_coin(&format!("tr({})", chain_key(93, 0)), 0);
        let outpoint = external.outpoint.clone();
        adopt_joint(&account, coin.clone(), external);
        let snapshot = account.active_attempt();
        for (request, signed) in [
            (&snapshot.request_psbt_v2_hex, &coin),
            (&snapshot.external_wallets[0].psbt_v2_hex, &outpoint),
        ] {
            let psbt = decode_psbt(request).expect("request");
            for (input, spent) in psbt.inputs.iter().zip(&psbt.unsigned_tx.input) {
                assert_eq!(
                    !input.tap_key_origins.is_empty(),
                    spent.previous_output.to_string() == *signed,
                    "only the input of the wallet names a key"
                );
                assert!(
                    input.witness_utxo.is_some(),
                    "every signature commits to every spent output"
                );
            }
        }
    }

    #[test]
    fn the_fee_counts_the_weight_of_an_external_input() {
        let (_directory, account, coin) =
            policy_account(&format!("tr({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
        let alone = account.simulate_transaction(payment(vec![coin.clone()]));
        let external = external_coin(&liana_wsh(), 0);
        let weight = external.variant.satisfaction_wu + 41 * 4;
        let joint = account.simulate_transaction(joint_payment(vec![coin], external));
        assert!(alone.is_valid && joint.is_valid, "both are crafted");
        // 2 sat/vB, each fee rounded up to a virtual byte.
        assert!(
            (joint.fee - alone.fee).abs_diff(weight.div_ceil(4) * 2) <= 2,
            "{} sats more for {weight} weight units",
            joint.fee - alone.fee
        );
        assert_eq!(
            (joint.input_total, joint.input_count),
            (120_000, 2),
            "both coins are counted"
        );
    }

    #[test]
    fn selection_completes_the_external_coins_with_coins_of_the_account() {
        let (_directory, account, coin) =
            policy_account(&format!("tr({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
        let external = external_coin(&format!("tr({})", chain_key(93, 0)), 0);
        let mut template = joint_payment(Vec::new(), external);
        // More than either coin holds.
        template.outputs[0].amount = 100_000;
        let selected = account.select_transaction_coins(template.clone());
        assert!(selected.complete, "selection: {}", selected.error);
        assert_eq!(
            selected.transaction.input_outpoints,
            [coin],
            "the account's coin completes the amount"
        );
        assert_eq!(
            selected.transaction.external_inputs.len(),
            1,
            "the external coin is still spent"
        );
        template.outputs[0].max = true;
        let drained = account.select_transaction_coins(template);
        assert!(drained.complete, "MAX: {}", drained.error);
        assert_eq!(
            drained.transaction.outputs[0].amount,
            120_000 - drained.transaction.fee,
            "MAX sends both coins"
        );
    }

    #[test]
    fn an_external_coin_is_refused_when_its_export_does_not_hold() {
        let descriptor = format!("tr({})", chain_key(CHAIN_SEED, 0));
        let (_directory, account, coin) = policy_account(&descriptor, CHAIN_TIP);
        let external = external_coin(&liana_wsh(), 0);
        let mut weight = external.clone();
        weight.variant.satisfaction_wu -= 100;
        let mut path = external.clone();
        path.variant.path_id = external_coin(&liana_wsh(), 1).variant.path_id;
        let mut script = external.clone();
        script.variant.descriptor = external_coin(&format!("tr({})", chain_key(93, 0)), 0)
            .variant
            .descriptor;
        let mut index = external.clone();
        index.variant.derivation_index += 1;
        let mut amount = external.clone();
        amount.amount += 1;
        let mut outpoint = external.clone();
        outpoint.outpoint = coin.clone();
        for (what, forged) in [
            ("weight", weight),
            ("path", path),
            ("descriptor", script),
            ("index", index),
            ("amount", amount),
            ("outpoint", outpoint),
            ("owner", external_coin(&descriptor, 0)),
        ] {
            let mut template = joint_payment(vec![coin.clone()], forged);
            if what == "owner" {
                let mut view = chain_view(&account, 20);
                view.outputs.push(chain_output(&account, 0, 7, 60_000, 150));
                assert!(account.set_chain_view(view), "report taken");
            }
            let crafted = account.craft_transaction(template.clone());
            assert!(!crafted.complete, "a coin with another {what} is refused");
            template.fee = 1_000;
            assert!(
                !account.finalize_transaction(template).is_ok,
                "no PSBT is built with another {what}"
            );
        }
        let mut twice = joint_payment(vec![coin.clone()], external.clone());
        twice.external_inputs.push(external.clone());
        assert!(
            !account.craft_transaction(twice).complete,
            "a coin is spent once"
        );
        let alone = joint_payment(Vec::new(), external);
        assert!(
            !account.craft_transaction(alone).complete,
            "a transaction spends a coin of the account"
        );
    }

    #[test]
    fn timelocks_of_two_wallets_are_met_together_or_refused() {
        let locked = |lock: u32| {
            format!(
                "tr({},and_v(v:pk({}),after({lock})))",
                chain_key(93, 0),
                chain_key(94, 0)
            )
        };
        let own = |lock: u32| {
            format!(
                "tr({},and_v(v:pk({}),after({lock})))",
                chain_key(CHAIN_SEED, 0),
                chain_key(92, 0)
            )
        };
        for (own_lock, external_lock, locktime) in [
            (150, 180, Some(180)),
            (180, 150, Some(180)),
            (150, 500_000_100, None),
        ] {
            let (_directory, account, coin) = policy_account(&own(own_lock), CHAIN_TIP);
            let template =
                joint_payment(vec![coin.clone()], external_coin(&locked(external_lock), 1));
            let crafted = account.craft_transaction(template).transaction;
            let unsigned = account.finalize_transaction(crafted.clone());
            assert!(unsigned.is_ok, "build: {}", unsigned.error);
            let spend = account.spend_leaves(vec![coin]).leaves[1].clone();
            let exported = account.export_transaction(crafted, spend, &[], &unsigned.psbt);
            assert_eq!(
                exported.is_ok(),
                locktime.is_some(),
                "after({own_lock}) with after({external_lock}): {}",
                exported.get_psbt_error()
            );
            if let Some(locktime) = locktime {
                let psbt = decode_psbt(&exported.bytes_v2_hex()).expect("exported PSBT");
                assert_eq!(
                    psbt.unsigned_tx.lock_time.to_consensus_u32(),
                    locktime,
                    "the highest of {own_lock} and {external_lock}"
                );
            }
        }
    }

    #[test]
    fn a_wsh_policy_spends_its_recovery_path_with_two_of_three_keys() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let recovery = account.spend_leaves(vec![coin.clone()]).leaves[1].clone();
        assert!(recovery.spendable, "its timelock is met 50 blocks on");
        let template = payment(vec![coin]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let adopted = account.adopt_transaction(template, recovery, &[], &unsigned.psbt);
        assert!(adopted.is_ok(), "adopted: {}", adopted.get_psbt_error());
        assert_eq!(
            account.active_attempt().signatures_required,
            2,
            "two of its three keys sign"
        );

        let first = sign_active(&account, 92);
        assert!(
            first.is_ok && first.tx_hex.is_empty(),
            "one signature is not enough: {}",
            first.error
        );
        let saved = account.saved_psbts(false);
        assert_eq!(
            (
                saved.entries[0].signatures_complete,
                saved.entries[0].signatures_required
            ),
            (1, 2),
            "the saved PSBT counts the ECDSA signature"
        );
        assert!(account.clear_active_attempt(), "the session is closed");
        let reopened = account.activate_saved_psbt(&saved.entries[0].record.id);
        assert!(reopened.is_ok, "reopened: {}", reopened.error);

        let last = sign_active(&account, 93);
        assert!(
            last.is_ok && last.finalize_error.is_empty(),
            "the second signature finalizes: {} {}",
            last.error,
            last.finalize_error
        );
        let tx: Transaction = deserialize_hex(&last.tx_hex).expect("finalized transaction");
        assert_eq!(
            tx.input[0].sequence,
            bitcoin::Sequence::from_height(10),
            "the input waits for the recovery timelock"
        );
        assert_eq!(
            account.saved_psbts(false).entries[0].signatures_complete,
            2,
            "finalized with the threshold, not with every key"
        );
    }

    #[test]
    fn a_wsh_policy_that_is_not_a_list_of_paths_stays_spendable() {
        let (_directory, account, coin) = policy_account(
            &format!(
                "wsh(thresh(2,pk({}),s:pk({}),sln:older(10)))",
                chain_key(CHAIN_SEED, 0),
                chain_key(92, 0)
            ),
            155,
        );
        let leaves = account.spend_leaves(vec![coin.clone()]).leaves;
        assert_eq!(leaves.len(), 1, "one entry for the whole script");
        assert!(
            leaves[0].key_path && leaves[0].spendable && leaves[0].threshold == 2,
            "it is spendable, both its signers asked for: {:?}",
            leaves[0]
        );
        let template = payment(vec![coin]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let tx = sign_adopted(
            &account,
            template,
            leaves[0].clone(),
            &unsigned.psbt,
            &[CHAIN_SEED, 92],
        );
        assert!(!tx.input[0].witness.is_empty(), "both keys spend it");
    }

    #[test]
    fn a_tapscript_multisig_needs_its_threshold() {
        let (_directory, account, coin) = policy_account(&liana_tr(), CHAIN_TIP);
        let leaves = account.spend_leaves(vec![coin.clone()]).leaves;
        assert_eq!(
            leaves
                .iter()
                .map(|leaf| (leaf.threshold, leaf.fingerprints.len()))
                .collect::<Vec<_>>(),
            [(1, 1), (2, 3), (1, 1)],
            "the key path and each leaf"
        );
        let template = payment(vec![coin]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let tx = sign_adopted(
            &account,
            template,
            leaves[1].clone(),
            &unsigned.psbt,
            &[CHAIN_SEED, 93],
        );
        assert_eq!(
            tx.input[0].sequence,
            bitcoin::Sequence::from_height(10),
            "the input waits for the leaf's timelock"
        );
    }

    #[test]
    fn a_bitbox_is_given_the_keys_of_the_chosen_path_alone() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let leaves = account.spend_leaves(vec![coin.clone()]).leaves;
        let template = payment(vec![coin]);
        for (leaf, kept) in leaves
            .into_iter()
            .zip([["0/3", "0/3"].as_slice(), ["0/3", "2/3", "2/3"].as_slice()])
        {
            let unsigned = account.finalize_transaction(template.clone());
            let exported = account.adopt_transaction(template.clone(), leaf, &[], &unsigned.psbt);
            assert!(exported.is_ok(), "adopted: {}", exported.get_psbt_error());
            let origins = |one_path| {
                let payload = usb_sign_payload(
                    &exported.bytes_v2_hex(),
                    &account.descriptor(),
                    false,
                    one_path,
                );
                assert!(payload.is_ok, "payload: {}", payload.error);
                let psbt = Psbt::from_str(&payload.psbt_base64).expect("PSBT v0");
                let mut paths: Vec<_> = psbt.inputs[0]
                    .bip32_derivation
                    .values()
                    .map(|(_, path)| path.to_string())
                    .collect();
                paths.sort();
                paths
            };
            assert_eq!(origins(true), kept, "only the keys of the path");
            assert_eq!(origins(false).len(), 5, "another device gets every key");
        }
    }

    #[test]
    fn a_bitbox_is_given_the_keys_of_the_path_of_each_coin() {
        let (_directory, account, coins, template, unsigned) = two_coins(&liana_wsh());
        let spend = coin_path(&account, &coins[0], 0).spend;
        let own = coin_path(&account, &coins[1], 1);
        let exported = account.export_transaction(template, spend, &[own], &unsigned);
        assert!(exported.is_ok(), "export: {}", exported.get_psbt_error());
        let payload =
            usb_sign_payload(&exported.bytes_v2_hex(), &account.descriptor(), false, true);
        assert!(payload.is_ok, "payload: {}", payload.error);
        let psbt = Psbt::from_str(&payload.psbt_base64).expect("PSBT v0");
        for (coin, keys) in coins.iter().zip([2, 3]) {
            let index = psbt
                .unsigned_tx
                .input
                .iter()
                .position(|input| input.previous_output.to_string() == *coin)
                .expect("the coin is spent");
            assert_eq!(
                psbt.inputs[index].bip32_derivation.len(),
                keys,
                "only the keys of its own path"
            );
        }
    }

    /// The PSBT of `unsigned` as another wallet hands it out: restricted to no path, its input
    /// carrying `sequence`.
    fn foreign_psbt(unsigned: &[u8], sequence: bitcoin::Sequence) -> Psbt {
        let mut psbt = PsbtV2::deserialize(unsigned)
            .expect("PSBTv2")
            .into_bitcoin_psbt()
            .expect("PSBT");
        psbt.unsigned_tx.input[0].sequence = sequence;
        psbt
    }

    #[test]
    fn a_psbt_of_another_wallet_is_restricted_to_the_path_of_its_transaction() {
        for (descriptor, sequence, path) in [
            (
                liana_wsh(),
                bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                (2, 2, 0),
            ),
            (liana_wsh(), bitcoin::Sequence::from_height(10), (2, 3, 10)),
            (
                liana_tr(),
                bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                (1, 1, 0),
            ),
            (liana_tr(), bitcoin::Sequence::from_height(10), (2, 3, 10)),
            (liana_tr(), bitcoin::Sequence::from_height(20), (1, 1, 20)),
        ] {
            let (_directory, account, coin) = policy_account(&descriptor, CHAIN_TIP);
            let unsigned = account.finalize_transaction(payment(vec![coin]));
            assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
            let foreign = foreign_psbt(&unsigned.psbt, sequence);
            let imported = account.import_psbt(&foreign.serialize());
            assert!(imported.is_ok, "imported: {}", imported.error);
            let saved = account.saved_psbts(false);
            let record = &saved.entries[0].record;
            assert_eq!(
                (
                    record.spend.threshold,
                    record.spend.fingerprints.len(),
                    record.spend.relative
                ),
                path,
                "the path its sequence {sequence} names"
            );
            let kept =
                crate::musig::decode_psbt(&record.original_psbt_v2_hex).expect("the saved PSBT");
            assert_eq!(
                kept.unsigned_tx, foreign.unsigned_tx,
                "its transaction is the imported one"
            );
        }
    }

    #[test]
    fn a_psbt_that_fits_two_paths_is_imported_once_one_is_signed() {
        // Key 91 or key 92, both now.
        let (_directory, account, coin) = policy_account(
            &format!(
                "tr({},{{pk({}),and_v(v:pk({}),older(20))}})",
                chain_key(CHAIN_SEED, 0),
                chain_key(92, 0),
                chain_key(94, 0)
            ),
            CHAIN_TIP,
        );
        let unsigned = account.finalize_transaction(payment(vec![coin]));
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let refused = account.import_psbt(&unsigned.psbt);
        assert!(
            !refused.is_ok && refused.error.contains("one spend path of a coin"),
            "nothing tells which key signs: {}",
            refused.error
        );
        let mut psbt = PsbtV2::deserialize(&unsigned.psbt).expect("PSBTv2");
        let descriptor = Descriptor::from_str(&account.descriptor()).expect("descriptor");
        HotSigner::new_from_xpriv(bitcoin::Network::Regtest, chain_master(92))
            .sign_v2(&mut psbt, descriptor.as_miniscript().expect("policy"))
            .expect("hot signature");
        let imported = account.import_psbt(&psbt.serialize().expect("signed PSBT"));
        assert!(imported.is_ok, "imported: {}", imported.error);
        assert_eq!(
            account.saved_psbts(false).entries[0]
                .record
                .spend
                .fingerprints,
            [chain_master(92).fingerprint(&Secp256k1::new()).to_string()],
            "the path of the key that signed"
        );
    }

    /// A change index the backend reports used, past the scanner's look-ahead of 20.
    const CHAIN_USED_CHANGE: u32 = 60;

    #[test]
    fn a_restored_transaction_gives_its_coins_when_it_is_the_account_s() {
        let (_directory, account) = chain_account();
        let paying = |script_pubkey: ScriptBuf, previous_output: OutPoint| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(60_000),
                script_pubkey,
            }],
        };
        let script = {
            let scanner = account.inner.as_ref().expect("account").account.scanner();
            scanner.recv_at(3).script_pubkey()
        };
        let elsewhere = ScriptBuf::new_op_return([1]);
        let funding = paying(script, OutPoint::new(Txid::from_byte_array([1; 32]), 0));
        let spend = paying(elsewhere.clone(), OutPoint::new(funding.compute_txid(), 0));
        let foreign = paying(elsewhere, OutPoint::new(Txid::from_byte_array([2; 32]), 0));
        let state = RestoredState {
            transactions: vec![spend.clone(), foreign.clone(), funding.clone()],
            ..RestoredState::default()
        };
        assert_eq!(account.restore_state(&state), Ok(0), "no PSBT is left");
        let scanner = account.inner.as_ref().expect("account").account.scanner();
        let known: BTreeSet<_> = scanner.tx_history().iter().map(|tx| tx.txid()).collect();
        assert_eq!(
            known,
            BTreeSet::from([funding.compute_txid(), spend.compute_txid()]),
            "the transactions paying the account and spending its coins, no other"
        );
        assert_eq!(account.coins().len(), 1, "its coin");
        assert!(
            scanner
                .coins()
                .values()
                .all(|coin| coin.status() == CoinStatus::Spent),
            "spent, whatever the order of the transactions"
        );
    }

    #[test]
    fn chain_view_adopts_change_past_the_scanner_look_ahead() {
        let (_directory, account) = chain_account();
        let mut view = chain_view(&account, 20);
        let spendable = view.outputs[0].outpoint.clone();
        view.used[1].last = CHAIN_USED_CHANGE;
        assert!(account.set_chain_view(view), "report taken");
        let template = payment(vec![spendable.clone()]);
        let unsigned = account.finalize_transaction(template.clone());
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let leaves = account.spend_leaves(vec![spendable]);
        assert!(leaves.is_ok, "spend paths: {}", leaves.error);
        let tx = sign_adopted(
            &account,
            template,
            leaves.leaves[0].clone(),
            &unsigned.psbt,
            &[CHAIN_SEED],
        );
        let scanner = account.inner.as_ref().expect("account").account.scanner();
        let change = scanner.change_at(CHAIN_USED_CHANGE + 1).script_pubkey();
        assert!(
            tx.output
                .iter()
                .any(|output| output.script_pubkey == change),
            "the change goes to the index after the one the backend reports used"
        );
        assert_eq!(
            crate::musig::change_tip(scanner),
            CHAIN_USED_CHANGE + 1,
            "that change index is registered"
        );
    }

    #[test]
    fn chain_view_imports_a_psbt_of_the_backend_coins() {
        let (_directory, account) = chain_account();
        let mut view = chain_view(&account, 20);
        let spendable = view.outputs[0].outpoint.clone();
        view.used[1].last = CHAIN_USED_CHANGE;
        assert!(account.set_chain_view(view), "report taken");
        let unsigned = account.finalize_transaction(payment(vec![spendable.clone()]));
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let imported = account.import_psbt(&unsigned.psbt);
        assert!(
            imported.is_ok && !imported.merged,
            "a PSBT of the backend's coin matching no saved one is saved: {}",
            imported.error
        );
        let saved = account.saved_psbts(false);
        let template = &saved
            .entries
            .iter()
            .find(|entry| entry.record.id == imported.record_id)
            .expect("the imported PSBT is listed")
            .record
            .tx_template;
        assert_eq!(
            (
                template.input_outpoints.clone(),
                template.outputs.len(),
                template.outputs[0].address.as_str()
            ),
            (vec![spendable], 1, EXTERNAL),
            "its one recipient is the payment, the change past the scanner's look-ahead \
             recognised as change"
        );
        let scanner = account.inner.as_ref().expect("account").account.scanner();
        assert_eq!(
            crate::musig::change_tip(scanner),
            CHAIN_USED_CHANGE + 1,
            "its change index is registered"
        );
    }

    #[test]
    fn an_added_psbt_spends_at_least_one_coin_of_the_account() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let unsigned = account.finalize_transaction(payment(vec![coin.clone()]));
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        // The recovery path of the account, beside an input of another wallet.
        let mut psbt = foreign_psbt(&unsigned.psbt, bitcoin::Sequence::from_height(10));
        let other = OutPoint::new(Txid::from_byte_array([7; 32]), 1);
        psbt.unsigned_tx.input.push(TxIn {
            previous_output: other,
            ..TxIn::default()
        });
        psbt.inputs.push(bitcoin::psbt::Input {
            witness_utxo: Some(TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [7; 20],
                )),
            }),
            ..bitcoin::psbt::Input::default()
        });
        let imported = account.import_psbt(&psbt.serialize());
        assert!(imported.is_ok, "one coin is enough: {}", imported.error);
        assert_eq!(
            imported.txid,
            psbt.unsigned_tx.compute_txid().to_string(),
            "the transaction added"
        );
        let saved = account.saved_psbts(false);
        let entry = &saved.entries[0];
        assert_eq!(
            entry.record.spend.relative, 10,
            "the path is read on the account's input alone"
        );
        assert_eq!(
            entry.frozen_template.input_outpoints,
            [coin, other.to_string()],
            "both inputs are kept"
        );

        psbt.unsigned_tx.input.remove(0);
        psbt.inputs.remove(0);
        let refused = account.import_psbt(&psbt.serialize());
        assert!(
            !refused.is_ok
                && refused
                    .error
                    .contains("does not spend this account's coins"),
            "none of its coins is refused: {}",
            refused.error
        );
        assert_eq!(account.saved_psbts(false).entries.len(), 1, "and not saved");
    }

    /// Drafts and saves the PSBT of `template` in place of the one of `replaced`.
    fn save_template(
        account: &MusigAccount,
        replaced: &str,
        template: TransactionTemplate,
    ) -> SavedPsbtImport {
        let draft = account.draft_psbt(replaced, template);
        assert!(draft.is_ok, "draft: {}", draft.error);
        account.save_draft(replaced, draft)
    }

    #[test]
    fn a_draft_of_two_coins_is_saved_whatever_the_order_of_its_inputs() {
        // No one holds the internal key, as in a multisig of Liana: an xpub of the NUMS point.
        let mut nums = Xpub::from_priv(&Secp256k1::new(), &chain_master(CHAIN_SEED));
        nums.public_key = bitcoin::secp256k1::PublicKey::from_str(
            "0250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
        )
        .expect("NUMS point");
        let leaves_only = format!(
            "tr({nums}/<0;1>/*,{{and_v(v:pk({}),older(20)),multi_a(2,{},{})}})",
            chain_key(93, 0),
            chain_key(CHAIN_SEED, 0),
            chain_key(92, 0)
        );
        for descriptor in [leaves_only, liana_tr(), liana_wsh()] {
            let (_directory, account, coins, _, _) = two_coins(&descriptor);
            let mut template = payment(coins.to_vec());
            template.outputs.clear();
            // Enough drafts to get both orders of the inputs.
            for _ in 0..20 {
                let saved = save_template(&account, "", template.clone());
                assert!(saved.is_ok, "draft of {descriptor}: {}", saved.error);
            }
        }
    }

    #[test]
    fn a_template_with_no_output_puts_its_coins_together() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let mut template = payment(vec![coin.clone()]);
        template.outputs.clear();
        let added = save_template(&account, "", template.clone());
        assert!(added.is_ok, "added: {}", added.error);
        let entry = &account.saved_psbts(false).entries[0];
        let psbt = crate::musig::decode_psbt(&entry.record.current_psbt_v2_hex).expect("PSBT");
        assert_eq!(psbt.outputs.len(), 1, "one output, the change");
        assert!(
            entry.frozen_template.outputs.is_empty(),
            "which is no recipient"
        );
        assert_eq!(
            entry.output_total + entry.frozen_template.fee,
            entry.input_total,
            "all but the fee comes back"
        );

        template.input_outpoints.clear();
        let refused = account.draft_psbt("", template.clone());
        assert!(
            !refused.is_ok && refused.error.contains("must name the coins"),
            "no coin to put together: {}",
            refused.error
        );
        template.input_outpoints.push(coin);
        template.fee_rate = 0.0;
        template.fee = entry.input_total;
        let refused = account.draft_psbt("", template);
        assert!(!refused.is_ok, "nothing is left after the fee");
        assert_eq!(account.saved_psbts(false).entries.len(), 1, "nothing saved");
    }

    #[test]
    fn a_template_is_saved_then_changed_in_its_psbt() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let added = save_template(&account, "", payment(Vec::new()));
        assert!(added.is_ok, "added: {}", added.error);
        assert!(
            !account.active_attempt().is_ok,
            "nothing starts being signed"
        );
        let saved = account.saved_psbts(false);
        assert_eq!(
            saved.entries[0].frozen_template.input_outpoints,
            [coin.clone()],
            "without inputs the account picks its coins"
        );
        assert!(
            account
                .label_saved_psbt(&added.record_id, "rent".into())
                .is_ok,
            "labelled"
        );
        let mut signed = PsbtV2::deserialize(
            &hex::decode(&saved.entries[0].record.current_psbt_v2_hex).expect("hex"),
        )
        .expect("PSBTv2");
        let descriptor = Descriptor::from_str(&account.descriptor()).expect("descriptor");
        HotSigner::new_from_xpriv(bitcoin::Network::Regtest, chain_master(CHAIN_SEED))
            .sign_v2(&mut signed, descriptor.as_miniscript().expect("policy"))
            .expect("hot signature");
        let merged =
            account.merge_psbt(&added.record_id, &signed.serialize().expect("signed PSBT"));
        assert!(merged.is_ok, "signed: {}", merged.error);
        assert_eq!(merged.txid, added.txid, "the same transaction");

        let mut template = payment(vec![coin]);
        template.outputs[0].amount = 30_000;
        let changed = save_template(&account, &added.record_id, template.clone());
        assert!(changed.is_ok, "changed: {}", changed.error);
        assert!(changed.txid != added.txid, "another transaction");
        let saved = account.saved_psbts(false);
        assert_eq!(saved.entries.len(), 1, "in place of the first one");
        let entry = &saved.entries[0];
        assert_eq!(
            (
                entry.txid.as_str(),
                entry.record.label.as_str(),
                entry.frozen_template.outputs[0].amount
            ),
            (changed.txid.as_str(), "rent", 30_000),
            "the label stays, the amount is the new one"
        );
        let current = crate::musig::decode_psbt(&entry.record.current_psbt_v2_hex).expect("PSBT");
        assert!(
            current.inputs[0].partial_sigs.is_empty(),
            "the signature of the first transaction is gone"
        );

        let gone = account.draft_psbt(&added.txid, template.clone());
        assert!(
            !gone.is_ok && gone.error.contains("not found"),
            "a txid names no saved PSBT: {}",
            gone.error
        );
        let draft = account.draft_psbt(&changed.record_id, template.clone());
        assert!(draft.is_ok, "draft: {}", draft.error);
        assert!(
            account.activate_saved_psbt(&changed.record_id).is_ok,
            "opened to sign"
        );
        for error in [
            account.draft_psbt(&changed.record_id, template).error,
            account.save_draft(&changed.record_id, draft).error,
        ] {
            assert!(
                error.contains("being signed"),
                "it does not change under who signs it: {error}"
            );
        }
        assert_eq!(
            account.saved_psbts(false).entries[0].txid,
            changed.txid,
            "it is the same still"
        );
    }

    /// The saved PSBT `id` of `account`.
    fn saved_psbt(account: &MusigAccount, id: &str) -> SavedPsbtEntry {
        let found = account.restore_saved_psbt(id);
        assert!(found.is_ok, "saved PSBT {id}: {}", found.error);
        found.entry
    }

    #[test]
    fn an_overwritten_psbt_is_the_new_one_on_the_path_it_tells() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let added = save_template(&account, "", payment(vec![coin.clone()]));
        assert!(added.is_ok, "added: {}", added.error);
        let id = added.record_id;
        assert!(
            account.label_saved_psbt(&id, "rent".into()).is_ok,
            "labelled"
        );
        account.take_changed_psbts();
        let former = saved_psbt(&account, &id).record;
        let mut psbt = parse_hex(&former.current_psbt_v2_hex).expect("saved PSBT");
        add_foreign_fields(&mut psbt);
        // The recovery path, a change no device can check, and data.
        psbt.inputs[0].sequence = bitcoin::Sequence::from_height(10);
        for output in &mut psbt.outputs {
            output.psbt.bip32_derivation.clear();
        }
        psbt.outputs.push(PsbtOutput {
            amount: Amount::ZERO,
            script_pubkey: Some(ScriptBuf::new_op_return([7, 8])),
            psbt: bitcoin::psbt::Output::default(),
        });
        let given = hex::encode(psbt.serialize().expect("PSBTv2"));
        let saved = account.overwrite_psbt(&id, &given);
        assert!(saved.is_ok, "overwritten: {}", saved.error);
        assert_eq!(saved.record_id, id, "the same saved PSBT");
        assert_ne!(saved.txid, added.txid, "another transaction");
        assert_eq!(account.take_changed_psbts(), [id.clone()], "one change");
        let entry = saved_psbt(&account, &id);
        for kept in [
            &entry.record.original_psbt_v2_hex,
            &entry.record.baseline_psbt_v2_hex,
            &entry.record.current_psbt_v2_hex,
        ] {
            assert_eq!(*kept, given, "byte for byte");
        }
        assert_eq!(
            (
                entry.record.label.as_str(),
                entry.record.created_at,
                entry.record.spend.relative
            ),
            ("rent", former.created_at, 10),
            "its label and creation date stay, its path is the one it tells now"
        );
        let addresses: Vec<_> = entry
            .frozen_template
            .outputs
            .iter()
            .map(|output| output.address.as_str())
            .collect();
        assert_eq!(addresses, [EXTERNAL, "0708"], "the recipient, then data");

        let record = entry.record;
        let refused = |edit: &dyn Fn(&mut PsbtV2), why: &str| {
            let mut psbt = psbt.clone();
            edit(&mut psbt);
            let given = hex::encode(psbt.serialize().expect("PSBTv2"));
            let refused = account.overwrite_psbt(&id, &given);
            assert!(
                !refused.is_ok && refused.error.contains(why),
                "refused for '{why}': {}",
                refused.error
            );
        };
        refused(
            &|psbt| psbt.inputs[0].previous_output.vout += 9,
            "this account's coins",
        );
        refused(
            &|psbt| psbt.inputs[0].psbt.witness_utxo = None,
            "Cannot read the PSBT fee",
        );
        refused(
            &|psbt| psbt.outputs[0].amount = Amount::from_sat(10_000_000),
            "Cannot read the PSBT fee",
        );
        let unknown = account.overwrite_psbt(&saved.txid, &given);
        assert!(
            !unknown.is_ok && unknown.error.contains("not found"),
            "a txid is no id: {}",
            unknown.error
        );
        assert!(account.activate_saved_psbt(&id).is_ok, "opened to sign");
        let open = account.overwrite_psbt(&id, &given);
        assert!(
            !open.is_ok && open.error.contains("being signed"),
            "open to sign: {}",
            open.error
        );
        assert_eq!(
            serde_json::to_value(saved_psbt(&account, &id).record).expect("JSON"),
            serde_json::to_value(&record).expect("JSON"),
            "nothing changed"
        );
    }

    #[test]
    fn an_overwritten_psbt_keeps_what_was_told_of_what_did_not_change() {
        type Edit = fn(&mut PsbtV2, usize);
        let leaf = format!("tr({},pk({}))", chain_key(93, 0), chain_key(94, 0));
        let same: Edit = |_, _| {};
        let origins: Edit = |psbt, index| {
            psbt.inputs[index].psbt.bip32_derivation.clear();
            psbt.inputs[index].psbt.tap_key_origins.clear();
        };
        let waits: Edit =
            |psbt, index| psbt.inputs[index].sequence = bitcoin::Sequence::from_height(10);
        let by_key: Edit = |psbt, index| psbt.inputs[index].psbt.tap_scripts.clear();
        for (descriptor, path, edit, kept) in [
            (leaf.clone(), 1, same, true),
            (leaf.clone(), 1, origins, true),
            (leaf, 1, by_key, false),
            (liana_wsh(), 0, origins, true),
            (liana_wsh(), 0, waits, false),
        ] {
            let (_directory, account, coin) =
                policy_account(&format!("tr({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
            let external = external_coin(&descriptor, path);
            let mut template = joint_payment(vec![coin.clone()], external.clone());
            template.outputs[0].label = "rent".into();
            let crafted = account.craft_transaction(template);
            assert!(crafted.complete, "craft: {}", crafted.error);
            let unsigned = account.finalize_transaction(crafted.transaction.clone());
            assert!(unsigned.is_ok, "build: {}", unsigned.error);
            let spend = account.spend_leaves(vec![coin]).leaves[0].clone();
            let adopted =
                account.adopt_transaction(crafted.transaction, spend, &[], &unsigned.psbt);
            assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
            let id = account.active_attempt().record_id;
            assert!(account.clear_active_attempt(), "closed");

            let mut psbt = parse_hex(&saved_psbt(&account, &id).record.current_psbt_v2_hex)
                .expect("saved PSBT");
            let index = psbt
                .inputs
                .iter()
                .position(|input| input.previous_output.to_string() == external.outpoint)
                .expect("the other account's coin");
            edit(&mut psbt, index);
            let recipient = bitcoin::Address::from_str(EXTERNAL)
                .expect("address")
                .assume_checked()
                .script_pubkey();
            let paid = psbt
                .outputs
                .iter()
                .position(|output| output.script_pubkey.as_ref() == Some(&recipient))
                .expect("the recipient");
            psbt.outputs[paid].amount -= Amount::from_sat(1000);
            let overwrite = |psbt: &PsbtV2| {
                let given = hex::encode(psbt.serialize().expect("PSBTv2"));
                let saved = account.overwrite_psbt(&id, &given);
                assert!(saved.is_ok, "overwritten: {}", saved.error);
                saved_psbt(&account, &id).record.tx_template
            };
            let told = overwrite(&psbt);
            assert_eq!(
                told.outputs[0].label, "rent",
                "another amount, the same recipient"
            );
            let paths: Vec<_> = told
                .external_inputs
                .iter()
                .map(|input| (input.account.as_str(), input.variant.path_id.as_str()))
                .collect();
            let expected = [("other", external.variant.path_id.as_str())];
            assert_eq!(
                paths,
                &expected[..usize::from(kept)],
                "the coin of {descriptor} on path {path}"
            );

            psbt.outputs[paid].script_pubkey =
                Some(ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::all_zeros()));
            assert!(
                overwrite(&psbt).outputs[0].label.is_empty(),
                "another recipient has no description"
            );
        }
    }

    #[test]
    fn a_path_that_two_leaves_share_is_not_guessed() {
        // Key 91 or key 92, both now.
        let (_directory, account, coin) = policy_account(
            &format!(
                "tr({},{{pk({}),and_v(v:pk({}),older(20))}})",
                chain_key(CHAIN_SEED, 0),
                chain_key(92, 0),
                chain_key(94, 0)
            ),
            CHAIN_TIP,
        );
        let unsigned = account.finalize_transaction(payment(vec![coin.clone()]));
        let leaf = account.spend_leaves(vec![coin.clone()]).leaves[1].clone();
        let adopted =
            account.adopt_transaction(payment(vec![coin.clone()]), leaf, &[], &unsigned.psbt);
        assert!(adopted.is_ok(), "adopt: {}", adopted.get_psbt_error());
        let id = account.active_attempt().record_id;
        assert!(account.clear_active_attempt(), "closed");
        let record = saved_psbt(&account, &id).record;
        let mut psbt = parse_hex(&record.current_psbt_v2_hex).expect("saved PSBT");
        let as_is = account.overwrite_psbt(&id, &record.current_psbt_v2_hex);
        assert!(as_is.is_ok, "its one leaf tells it: {}", as_is.error);
        let kept = saved_psbt(&account, &id).record;
        assert_eq!(
            serde_json::to_value(&kept.spend).expect("JSON"),
            serde_json::to_value(&record.spend).expect("JSON"),
            "the same path"
        );

        // The whole tree: either key could sign.
        let whole = PsbtV2::deserialize(&unsigned.psbt).expect("PSBTv2");
        psbt.inputs[0] = whole.inputs[0].clone();
        let given = hex::encode(psbt.serialize().expect("PSBTv2"));
        let refused = account.overwrite_psbt(&id, &given);
        assert!(
            !refused.is_ok && refused.error.contains("one spend path of a coin"),
            "nothing tells which one: {}",
            refused.error
        );
        assert_eq!(
            serde_json::to_value(saved_psbt(&account, &id).record).expect("JSON"),
            serde_json::to_value(&kept).expect("JSON"),
            "nothing changed"
        );
    }

    #[test]
    fn a_stale_signature_is_told_once_none_is_waited_for() {
        let (_directory, account, coin) =
            policy_account(&format!("wpkh({})", chain_key(CHAIN_SEED, 0)), CHAIN_TIP);
        let added = save_template(&account, "", payment(vec![coin]));
        assert!(added.is_ok, "added: {}", added.error);
        let id = added.record_id;
        let mut psbt =
            parse_hex(&saved_psbt(&account, &id).record.current_psbt_v2_hex).expect("saved PSBT");
        let descriptor = Descriptor::from_str(&account.descriptor()).expect("descriptor");
        HotSigner::new_from_xpriv(bitcoin::Network::Regtest, chain_master(CHAIN_SEED))
            .sign_v2(&mut psbt, descriptor.as_miniscript().expect("policy"))
            .expect("hot signature");
        psbt.outputs[0].amount -= Amount::from_sat(1000);
        let given = hex::encode(psbt.serialize().expect("PSBTv2"));
        let saved = account.overwrite_psbt(&id, &given);
        assert!(saved.is_ok, "saved as it is: {}", saved.error);
        assert!(account.activate_saved_psbt(&id).is_ok, "opened to sign");
        let snapshot = account.finalize_active_attempt();
        assert!(
            snapshot.tx_hex.is_empty() && snapshot.finalize_error.contains("cannot be finalized"),
            "the signature is of another transaction: {}",
            snapshot.finalize_error
        );
    }

    #[test]
    fn a_changed_psbt_keeps_its_spend_path() {
        let (_directory, account, coin) = policy_account(&liana_wsh(), CHAIN_TIP);
        let unsigned = account.finalize_transaction(payment(vec![coin.clone()]));
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let recovery = foreign_psbt(&unsigned.psbt, bitcoin::Sequence::from_height(10));
        let added = account.import_psbt(&recovery.serialize());
        assert!(added.is_ok, "added: {}", added.error);
        let leaves = account.spend_leaves(vec![coin.clone()]).leaves;
        assert!(
            leaves
                .iter()
                .any(|leaf| leaf.relative == 10 && leaf.spendable),
            "the recovery path is open: {leaves:?}"
        );
        let mut template = payment(vec![coin]);
        template.outputs[0].amount = 30_000;
        let changed = save_template(&account, &added.record_id, template);
        assert!(changed.is_ok, "changed: {}", changed.error);
        assert_eq!(
            account.saved_psbts(false).entries[0].record.spend.relative,
            10,
            "still the recovery path, not the primary one"
        );
    }

    #[test]
    fn a_merged_psbt_brings_its_signature_to_the_saved_one_alone() {
        let (_directory, account, coin) = policy_account(
            &format!(
                "wsh(multi(2,{},{}))",
                chain_key(CHAIN_SEED, 0),
                chain_key(92, 0)
            ),
            CHAIN_TIP,
        );
        let unsigned = account.finalize_transaction(payment(vec![coin]));
        assert!(unsigned.is_ok, "finalize: {}", unsigned.error);
        let refused = account.merge_psbt("unknown", &unsigned.psbt);
        assert!(
            !refused.is_ok && refused.error.contains("not found"),
            "one not saved is refused: {}",
            refused.error
        );
        assert!(
            account.saved_psbts(true).entries.is_empty(),
            "and nothing is saved"
        );

        let imported = account.import_psbt(&unsigned.psbt);
        assert!(imported.is_ok, "imported: {}", imported.error);
        let mut signed = PsbtV2::deserialize(&unsigned.psbt).expect("PSBTv2");
        let descriptor = Descriptor::from_str(&account.descriptor()).expect("descriptor");
        HotSigner::new_from_xpriv(bitcoin::Network::Regtest, chain_master(92))
            .sign_v2(&mut signed, descriptor.as_miniscript().expect("policy"))
            .expect("hot signature");
        let merged = account.merge_psbt(
            &imported.record_id,
            &signed.serialize().expect("signed PSBT"),
        );
        assert!(
            merged.is_ok && merged.merged && merged.record_id == imported.record_id,
            "merged into the saved one: {}",
            merged.error
        );
        let saved = account.saved_psbts(true);
        assert_eq!(saved.entries.len(), 1, "no other PSBT is saved");
        let current =
            crate::musig::decode_psbt(&saved.entries[0].record.current_psbt_v2_hex).expect("PSBT");
        assert_eq!(
            current.inputs[0].partial_sigs.len(),
            1,
            "it holds the signature"
        );
    }

    #[test]
    fn chain_heights_are_the_first_coin_and_the_tip_of_the_backend() {
        let (_directory, account) = chain_account();
        assert_eq!(account.chain_heights().0, None, "no coin yet");
        let view = chain_view(&account, 20);
        let tip = u32::try_from(view.tip).expect("tip");
        assert!(account.set_chain_view(view), "report taken");
        assert_eq!(
            account.chain_heights(),
            (Some(110), Some(tip)),
            "the lowest coin, a spent one, and the backend's tip"
        );
    }

    #[test]
    fn chain_view_funds_list_the_backend_coins_spendable_now() {
        let (_directory, account) = chain_account();
        let view = chain_view(&account, 20);
        let outpoints: Vec<String> = view
            .outputs
            .iter()
            .map(|output| output.outpoint.clone())
            .collect();
        assert!(account.set_chain_view(view), "report taken");
        let funds = account.funds_snapshot();
        assert!(funds.is_ok, "funds: {}", funds.error);
        let mut listed: Vec<String> = funds
            .coins
            .iter()
            .map(|coin| coin.outpoint.clone())
            .collect();
        listed.sort();
        let mut expected = outpoints.clone();
        expected.sort();
        assert_eq!(listed, expected, "the funds list the backend's coins");
        assert_eq!(
            funds.spendable,
            vec![outpoints[0].clone()],
            "spendable now: the confirmed coin, neither the immature coinbase nor the spent one"
        );
    }

    #[test]
    fn chain_view_asks_a_reveal_of_change_past_the_backend_window() {
        let (_directory, account) = chain_account();
        // A gap limit of 1: the backend watches change up to index 3, past its used 2.
        let view = chain_view(&account, 1);
        let spendable = view.outputs[0].outpoint.clone();
        assert!(account.set_chain_view(view), "report taken");
        let leaves = account.spend_leaves(vec![spendable.clone()]);
        assert!(leaves.is_ok, "spend paths: {}", leaves.error);
        let template = payment(vec![spendable]);
        let change_of = |psbt: &[u8]| {
            let change = account.chain_change(template.clone(), psbt);
            assert!(change.is_ok, "the change: {}", change.error);
            (
                change.descriptor,
                change.keychain,
                change.index,
                change.reveal,
            )
        };

        let first = account.finalize_transaction(template.clone());
        assert!(first.is_ok, "finalize: {}", first.error);
        assert_eq!(
            change_of(&first.psbt),
            (0, 1, 3, false),
            "change index 3 is the last the backend watches: no reveal"
        );
        let exported = account.export_transaction(
            template.clone(),
            leaves.leaves[0].clone(),
            &[],
            &first.psbt,
        );
        assert!(
            exported.is_ok(),
            "the export registers change 3: {}",
            exported.get_psbt_error()
        );

        let second = account.finalize_transaction(template.clone());
        assert!(second.is_ok, "finalize: {}", second.error);
        assert_eq!(
            change_of(&second.psbt),
            (0, 1, 4, true),
            "change index 4 is past the backend's window: it is revealed before the PSBT is \
             handed out"
        );

        account.clear_chain_view();
        assert!(
            !change_of(&second.psbt).3,
            "on the Electrum scanner no change is revealed"
        );
    }

    #[test]
    fn chain_view_receive_addresses_go_past_the_used_index_and_ask_a_reveal_past_the_window() {
        let (_directory, account) = chain_account();
        let mut unused = chain_view(&account, 20);
        unused.outputs.clear();
        unused.used.clear();
        assert!(account.set_chain_view(unused), "report taken");
        assert_eq!(
            account.next_chain_receive("taproot").index,
            1,
            "with nothing used the first address handed out is at index 1"
        );
        assert!(
            account.set_chain_view(chain_view(&account, 20)),
            "report taken"
        );
        let next = account.next_chain_receive("taproot");
        assert!(next.is_ok, "next receive: {}", next.error);
        assert_eq!(
            (next.descriptor, next.keychain, next.index, next.reveal),
            (0, 0, 6, false),
            "index 6 follows the used index 5, inside the 20 watched past it"
        );
        let taken = account.take_chain_receive(next.index);
        assert!(taken.is_ok, "hand out: {}", taken.error);
        let expected = account
            .inner
            .as_ref()
            .expect("account")
            .account
            .scanner()
            .recv_at(6)
            .to_string();
        assert_eq!(
            (taken.address.address.as_str(), taken.address.path.as_str()),
            (expected.as_str(), "0/6"),
            "receive index 6 is handed out"
        );
        assert!(
            !account.take_chain_receive(6).is_ok,
            "an index handed out is not handed out again"
        );

        assert!(
            account.set_chain_view(chain_view(&account, 1)),
            "report taken"
        );
        let next = account.next_chain_receive("taproot");
        assert_eq!(
            (next.index, next.reveal),
            (7, true),
            "index 7 is past the used index 5 and its gap of 1: the backend reveals it first"
        );
        assert!(
            !account.next_chain_receive("segwit").is_ok,
            "a kind the account does not receive on is refused"
        );
        assert!(
            account
                .new_receive_address("taproot")
                .error
                .contains("blockchain backend plugin"),
            "no address bypasses the reveal"
        );

        let mut forged = chain_view(&account, 20);
        forged.outputs[0].index = 4;
        assert!(
            !account.set_chain_view(forged),
            "an output whose script its index does not derive is refused"
        );
        let crafted = account.select_transaction_coins(payment(Vec::new()));
        assert!(
            !crafted.complete && crafted.error.contains("does not derive"),
            "a refused report crafts nothing: {}",
            crafted.error
        );
    }
}
