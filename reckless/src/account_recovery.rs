//! An account whose saved state no longer parses, after a change of format or a damaged
//! file: bwk opens all of it or nothing. Its state is recreated from what a scan cannot
//! find again, and the scan brings back the rest.

use std::path::{Path, PathBuf};

use bwk::{
    bwk_electrum::{
        header_store::StartError,
        label_store::{decode_key, decode_label},
        open,
        profile::{TIP_CHANGE_ROW, TIP_RECEIVE_ROW},
    },
    persist::{PersistError, ACCOUNT_STORE_KEY, LABELS_STORE_KEY},
};
use bwk_sp::account::AccountError;

use crate::{
    account_storage::{AccountStorage, Rows},
    app_state::app_last_endpoint,
    config::{datadir, Config, CONFIG_FILE},
    ffi::{AccountLoadFailure, AccountRecreation, BackendServer},
    saved_psbt::{self, SAVED_PSBTS_FILE},
};

/// The row of a silent payment store holding the block it is scanned from. bwk keeps its
/// name private.
const SCAN_START_ROW: &str = "birthday_height";

/// Why an account did not open.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub(crate) struct OpenError {
    pub(crate) failure: AccountLoadFailure,
    message: String,
}

impl From<String> for OpenError {
    fn from(message: String) -> Self {
        Self {
            failure: AccountLoadFailure::Other,
            message,
        }
    }
}

impl From<OpenError> for String {
    fn from(error: OpenError) -> Self {
        error.message
    }
}

impl From<open::Error> for OpenError {
    fn from(error: open::Error) -> Self {
        Self {
            failure: open_failure(&error),
            message: error.to_string(),
        }
    }
}

impl From<AccountError> for OpenError {
    fn from(error: AccountError) -> Self {
        let failure = match &error {
            AccountError::Persist(error) | AccountError::HeaderStart(StartError::Open(error)) => {
                persist_failure(error)
            }
            AccountError::Open(error) => open_failure(error),
            _ => AccountLoadFailure::Other,
        };
        Self {
            failure,
            message: error.to_string(),
        }
    }
}

fn open_failure(error: &open::Error) -> AccountLoadFailure {
    match error {
        open::Error::Persist(error) | open::Error::HeaderStore(StartError::Open(error)) => {
            persist_failure(error)
        }
        _ => AccountLoadFailure::Other,
    }
}

fn persist_failure(error: &PersistError) -> AccountLoadFailure {
    match error {
        PersistError::Serde(_) => AccountLoadFailure::Corrupted,
        PersistError::DbVersionTooNew { .. } => AccountLoadFailure::TooNew,
        _ => AccountLoadFailure::Other,
    }
}

/// What can still be read of a file, as a new one.
pub(crate) struct Salvaged {
    pub(crate) file: Vec<u8>,
    /// Whether some of it is left out.
    pub(crate) lost: bool,
}

pub fn recreate_account(account_name: String) -> AccountRecreation {
    match recreate(datadir(), &account_name) {
        Ok(recreated) => recreated,
        Err(error) => {
            log::error!("account '{account_name}' is not recreated: {error}");
            AccountRecreation {
                error,
                ..AccountRecreation::default()
            }
        }
    }
}

fn recreate(data_dir: PathBuf, name: &str) -> Result<AccountRecreation, String> {
    let (plugin, storage) = saved_account(&data_dir, name)?;
    let _lease = storage.lease()?;
    let bytes = storage.read(CONFIG_FILE)?.ok_or("account not found")?;
    let mut config = readable_config(&bytes, plugin)?;
    config.data_dir = data_dir;
    // An invalid descriptor would only move the failure to the new state.
    match plugin {
        "sp" => config.to_sp_config().map(drop)?,
        _ => config.to_musig_config().map(drop)?,
    }

    let mut files = vec![(
        CONFIG_FILE.to_string(),
        serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?,
    )];
    let mut labels_lost = false;
    for store in storage.stores()? {
        let path = format!("{store}/{LABELS_STORE_KEY}.json");
        labels_lost |= salvage(&storage, path, salvaged_labels, &mut files);
        let path = format!("{store}/{ACCOUNT_STORE_KEY}.json");
        salvage(&storage, path, salvaged_indexes, &mut files);
    }
    let psbts_lost = salvage(
        &storage,
        SAVED_PSBTS_FILE.into(),
        saved_psbt::salvaged_file,
        &mut files,
    );
    storage.recreate(files)?;
    Ok(AccountRecreation {
        is_ok: true,
        error: String::new(),
        labels_lost,
        psbts_lost,
    })
}

/// The storage of the account `name`, and the module owning it.
fn saved_account(data_dir: &Path, name: &str) -> Result<(&'static str, AccountStorage), String> {
    for plugin in ["sp", "musig"] {
        let storage = AccountStorage::named(data_dir.into(), plugin, name)?;
        if storage.read(CONFIG_FILE)?.is_some() {
            return Ok((plugin, storage));
        }
    }
    Err("account not found".into())
}

/// The config `bytes`, or what is left of it, its unreadable settings at their default.
fn readable_config(bytes: &[u8], plugin: &str) -> Result<Config, String> {
    if let Ok(config) = serde_json::from_slice(bytes) {
        return Ok(config);
    }
    let salvaged = Config::salvaged(bytes, plugin)?;
    for field in [
        "network",
        "descriptor",
        "segwit_descriptor",
        "taproot_descriptor",
    ] {
        if salvaged.unreadable.iter().any(|name| name == field) {
            return Err(format!("the account's {field} is unreadable"));
        }
    }
    let mut config = salvaged.config;
    // An SP account does not open without a BlindBit server.
    if plugin == "sp" && config.blindbit_url.is_empty() {
        config.blindbit_url = app_last_endpoint(BackendServer::Blindbit, config.network);
    }
    Ok(config)
}

/// Adds to `files` what `read` still reads of the account's file `path`, if it has one.
/// Whether some of it is lost.
fn salvage(
    storage: &AccountStorage,
    path: String,
    read: fn(&[u8]) -> Result<Salvaged, String>,
    files: &mut Vec<(String, Vec<u8>)>,
) -> bool {
    let salvaged = match storage.read(&path) {
        Ok(None) => return false,
        Ok(Some(bytes)) => read(&bytes),
        Err(error) => Err(error),
    };
    match salvaged {
        Ok(salvaged) => {
            files.push((path, salvaged.file));
            salvaged.lost
        }
        Err(error) => {
            log::warn!("'{path}' is unreadable: {error}");
            true
        }
    }
}

fn salvaged_labels(bytes: &[u8]) -> Result<Salvaged, String> {
    salvaged_rows(bytes, |key, label| {
        decode_key(key).is_ok() && decode_label(label).is_ok()
    })
}

/// The last address indexes handed out and the block the account is scanned from. The scan
/// progress is left out, for the account to be scanned again.
fn salvaged_indexes(bytes: &[u8]) -> Result<Salvaged, String> {
    salvaged_rows(bytes, |key, index| {
        [TIP_RECEIVE_ROW, TIP_CHANGE_ROW, SCAN_START_ROW].contains(&key)
            && serde_json::from_slice::<u32>(index).is_ok()
    })
}

fn salvaged_rows(bytes: &[u8], keep: fn(&str, &[u8]) -> bool) -> Result<Salvaged, String> {
    let mut rows = Rows::decode(Some(bytes.to_vec())).map_err(|e| e.to_string())?;
    let saved = rows.rows.len();
    rows.rows.retain(|key, row| keep(key, row));
    Ok(Salvaged {
        lost: rows.rows.len() < saved,
        file: serde_json::to_vec(&rows).map_err(|e| e.to_string())?,
    })
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, str::FromStr};

    use base64::{prelude::BASE64_STANDARD, Engine};
    use bitcoin::{
        bip32::{DerivationPath, Xpriv, Xpub},
        secp256k1::Secp256k1,
    };
    use serde_json::{json, Value};
    use temp_dir::TempDir;

    use crate::{
        account::new_account_offline,
        account_recovery::recreate,
        account_storage::{AccountStorage, Rows},
        config::{segwit_descriptor_for, taproot_descriptor_for, Config},
        ffi::{AccountLoadFailure, LabelKind, Network},
        musig::new_musig_account_offline,
        state_crypt,
    };

    const NAME: &str = "recovered";
    const SP_DESCRIPTOR: &str = "sp(L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1,0260b2003c386519fc9eadf2b5cf124dd8eea4c4e68d5e154050a9346ea98ce600)";
    const BLINDBIT: &str = "http://127.0.0.1:1";

    fn outpoint() -> String {
        format!("{}:0", "01".repeat(32))
    }

    /// An SP account with both its sub-accounts, saved in `dir`.
    fn sp_config(dir: &TempDir) -> Config {
        state_crypt::unlock_for_tests();
        let secp = Secp256k1::new();
        let master =
            Xpriv::new_master(bitcoin::Network::Regtest, &[31; 32]).expect("fixture master");
        let xpub = |path: &str| {
            let path = DerivationPath::from_str(path).expect("fixture path");
            let child = master.derive_priv(&secp, &path).expect("fixture child");
            Xpub::from_priv(&secp, &child).to_string()
        };
        let fingerprint = master.fingerprint(&secp).to_string();
        let mut config = Config::new(
            NAME.into(),
            Network::Regtest,
            SP_DESCRIPTOR.into(),
            BLINDBIT.into(),
            "127.0.0.1:2".into(),
            None,
        );
        config.data_dir = dir.path().into();
        config.scan_start = Some(77);
        config.segwit_descriptor =
            segwit_descriptor_for(fingerprint.clone(), xpub("m/84'/1'/0'"), Network::Regtest);
        config.taproot_descriptor =
            taproot_descriptor_for(fingerprint, xpub("m/86'/1'/0'"), Network::Regtest);
        config.write_file().expect("SP config");
        config
    }

    /// Opens the SP account of `config`, which creates its stores, then closes it.
    fn create_stores(config: &Config) {
        let mut account = new_account_offline(config);
        assert!(account.is_ok(), "new account: {}", account.get_error());
        assert_eq!(account.shutdown_backend(), "", "the account is saved");
    }

    fn musig_config(dir: &TempDir) -> Config {
        let mut config = sp_config(dir);
        config.account_name = "policy".into();
        config.plugin_id = "musig".into();
        config.descriptor = std::mem::take(&mut config.taproot_descriptor);
        config.segwit_descriptor.clear();
        config.write_file().expect("Multikey config");
        config
    }

    /// A row store file of version `version` holding `rows`.
    fn rows_file(version: u32, rows: &[(&str, Value)]) -> Vec<u8> {
        let rows: BTreeMap<_, _> = rows
            .iter()
            .map(|(key, value)| (*key, BASE64_STANDARD.encode(value.to_string())))
            .collect();
        json!({"version": version, "rows": rows})
            .to_string()
            .into_bytes()
    }

    /// A coin and its transaction as bwk 1f86de9 saved them.
    fn write_old_format(storage: &AccountStorage) {
        let coin = json!({
            "outpoint": outpoint(),
            "output": {
                "blockheight": 120,
                "tweak": vec![1; 32],
                "amount": 1000,
                "script": format!("5120{}", "02".repeat(32)),
                "label": null,
                "spend_status": "Unspent",
            },
        });
        let txid = "01".repeat(32);
        let tx = json!({
            "txid": txid,
            "tx": null,
            "fee": null,
            "height": 120,
            "timestamp": null,
            "label": null,
            "change": 0,
        });
        for (file, bytes) in [
            ("sp/coins.json", rows_file(1, &[(&outpoint(), coin)])),
            ("sp/txs.json", rows_file(1, &[(&txid, tx)])),
        ] {
            storage.write(file, bytes, false).expect("old format store");
        }
    }

    /// The file `file` of the state kept of a recreated account.
    fn kept_file(dir: &TempDir, plugin: &str, name: &str, file: &str) -> Option<Vec<u8>> {
        AccountStorage::named(dir.path().into(), plugin, name)
            .expect("account storage")
            .corrupted_file(file)
    }

    #[test]
    fn an_sp_account_in_the_old_format_is_recreated() {
        let dir = TempDir::new().expect("isolated account");
        let config = sp_config(&dir);
        let mut account = new_account_offline(&config);
        assert!(account.is_ok(), "new account: {}", account.get_error());
        let label = account.set_label(LabelKind::Outpoint, outpoint(), "kept label".into());
        assert!(label.is_ok, "label: {}", label.error);
        assert_eq!(account.shutdown_backend(), "", "the account is saved");
        drop(account);
        let storage = AccountStorage::open(&config).expect("account storage");
        write_old_format(&storage);
        let indexes = [("receive_index", json!(5)), ("change_index", json!(3))];
        storage
            .write("sub-0/account.json", rows_file(1, &indexes), false)
            .expect("address indexes");
        let progress = [
            ("last_scanned_height", json!(200)),
            ("last_spend_height", json!(200)),
            ("birthday_height", json!(42)),
        ];
        storage
            .write("sp/account.json", rows_file(1, &progress), false)
            .expect("scan progress");
        let old_coins = storage.read("sp/coins.json").expect("old coins");

        let failed = new_account_offline(&config);
        assert!(!failed.is_ok(), "the old format does not open");
        assert_eq!(
            failed.load_failure(),
            AccountLoadFailure::Corrupted,
            "it is told corrupted: {}",
            failed.get_error()
        );
        drop(failed);
        let recreated = recreate(dir.path().into(), NAME).expect("recreated account");
        assert!(recreated.is_ok, "recreated: {}", recreated.error);
        assert!(!recreated.labels_lost, "every label is kept");
        assert!(!recreated.psbts_lost, "it has no saved PSBT to lose");

        assert_eq!(
            kept_file(&dir, "sp", NAME, "sp/coins.json"),
            old_coins,
            "the old coins are kept as they were"
        );
        for gone in ["sp/coins.json", "sp/txs.json"] {
            assert_eq!(
                storage.read(gone),
                Ok(None),
                "{gone} is not in the new state"
            );
        }
        let rows = |file: &str| {
            Rows::decode(storage.read(file).expect("readable store"))
                .expect("row store")
                .rows
        };
        assert_eq!(
            rows("sub-0/account.json"),
            BTreeMap::from([
                ("change_index".to_string(), b"3".to_vec()),
                ("receive_index".to_string(), b"5".to_vec()),
            ]),
            "the address indexes are kept"
        );
        assert_eq!(
            rows("sp/account.json"),
            BTreeMap::from([("birthday_height".to_string(), b"42".to_vec())]),
            "the start block is kept, the scan progress is not"
        );
        let configs = AccountStorage::configs(dir.path().into(), "sp")
            .expect("the accounts are listed")
            .configs;
        assert_eq!(configs.len(), 1, "the old state is not listed");
        assert_eq!(configs[0].electrum_url, "127.0.0.1:2", "Electrum server");
        assert_eq!(configs[0].blindbit_url, BLINDBIT, "BlindBit server");

        let mut account = new_account_offline(&config);
        assert!(account.is_ok(), "it opens: {}", account.get_error());
        let labels = account.labels();
        assert!(
            labels
                .labels
                .iter()
                .any(|label| label.id == outpoint() && label.text == "kept label"),
            "the label is back"
        );
        assert_eq!(account.shutdown_backend(), "", "it closes");
    }

    #[test]
    fn an_unreadable_label_is_left_out() {
        let dir = TempDir::new().expect("isolated account");
        let config = sp_config(&dir);
        let storage = AccountStorage::open(&config).expect("account storage");
        create_stores(&config);
        let key = json!({ "OutPoint": outpoint() }).to_string();
        let labels = [(key.as_str(), json!("kept")), ("not a key", json!("lost"))];
        storage
            .write("sp/labels.json", rows_file(1, &labels), false)
            .expect("labels");
        assert_eq!(
            new_account_offline(&config).load_failure(),
            AccountLoadFailure::Corrupted,
            "one bad label refuses the account"
        );
        let recreated = recreate(dir.path().into(), NAME).expect("recreated account");
        assert!(recreated.labels_lost, "the lost label is told");
        let rows = Rows::decode(storage.read("sp/labels.json").expect("labels"))
            .expect("row store")
            .rows;
        assert_eq!(
            rows,
            BTreeMap::from([(key, b"\"kept\"".to_vec())]),
            "only the readable label is kept"
        );
        assert!(new_account_offline(&config).is_ok(), "it opens again");
    }

    #[test]
    fn a_multikey_account_keeps_its_readable_state() {
        let dir = TempDir::new().expect("isolated account");
        let config = musig_config(&dir);
        let mut account = new_musig_account_offline(&config);
        assert!(account.is_ok(), "new account: {}", account.get_error());
        assert_eq!(account.shutdown_backend(), "", "the account is saved");
        drop(account);
        let storage = AccountStorage::open(&config).expect("account storage");
        storage
            .write("wallet/statuses.json", b"not json".to_vec(), false)
            .expect("damaged store");
        storage
            .write(
                "saved_psbts.json",
                json!({"version": 1, "records": [{"id": "damaged"}]})
                    .to_string()
                    .into_bytes(),
                false,
            )
            .expect("damaged PSBT");
        assert_eq!(
            new_musig_account_offline(&config).load_failure(),
            AccountLoadFailure::Corrupted,
            "a damaged store is told corrupted"
        );
        let recreated =
            recreate(dir.path().into(), &config.account_name).expect("recreated account");
        assert!(recreated.psbts_lost, "the lost PSBT is told");
        assert!(!recreated.labels_lost, "no label is lost");
        let mut account = new_musig_account_offline(&config);
        assert!(account.is_ok(), "it opens: {}", account.get_error());
        assert!(account.saved_psbts(true).is_ok, "its saved PSBTs load");
        assert_eq!(account.shutdown_backend(), "", "it closes");
    }

    #[test]
    fn a_partial_config_keeps_its_readable_settings() {
        let dir = TempDir::new().expect("isolated account");
        let config = sp_config(&dir);
        let storage = AccountStorage::open(&config).expect("account storage");
        let mut fields = serde_json::to_value(&config).expect("config fields");
        fields["dust_limit"] = json!("many");
        storage
            .write("config.json", fields.to_string().into_bytes(), false)
            .expect("damaged config");
        let recreated = recreate(dir.path().into(), NAME).expect("recreated account");
        assert!(recreated.is_ok, "recreated: {}", recreated.error);
        let configs = AccountStorage::configs(dir.path().into(), "sp")
            .expect("the accounts are listed")
            .configs;
        assert_eq!(configs[0].dust_limit, None, "the bad setting is dropped");
        assert_eq!(configs[0].scan_start, Some(77), "the start block is kept");
        assert_eq!(configs[0].blindbit_url, BLINDBIT, "the server is kept");
        assert_eq!(
            configs[0].segwit_descriptor, config.segwit_descriptor,
            "the sub-account is kept"
        );
    }

    #[test]
    fn an_unreadable_descriptor_changes_nothing() {
        for (field, value) in [
            ("descriptor", json!(7)),
            ("descriptor", json!("sp(damaged)")),
            ("segwit_descriptor", json!(7)),
            ("network", json!("Moon")),
        ] {
            let dir = TempDir::new().expect("isolated account");
            let config = sp_config(&dir);
            let storage = AccountStorage::open(&config).expect("account storage");
            let mut fields = serde_json::to_value(&config).expect("config fields");
            fields[field] = value.clone();
            let bytes = fields.to_string().into_bytes();
            storage
                .write("config.json", bytes.clone(), false)
                .expect("damaged config");
            assert!(
                recreate(dir.path().into(), NAME).is_err(),
                "{field} {value} is refused"
            );
            assert_eq!(
                storage.read("config.json"),
                Ok(Some(bytes)),
                "{field} {value}: the account is as it was"
            );
            assert_eq!(
                kept_file(&dir, "sp", NAME, "config.json"),
                None,
                "{field} {value}: nothing is moved"
            );
        }
    }

    #[test]
    fn a_newer_state_is_not_corrupted() {
        let dir = TempDir::new().expect("isolated account");
        let config = sp_config(&dir);
        let storage = AccountStorage::open(&config).expect("account storage");
        create_stores(&config);
        storage
            .write("sp/coins.json", rows_file(99, &[]), false)
            .expect("newer store");
        assert_eq!(
            new_account_offline(&config).load_failure(),
            AccountLoadFailure::TooNew,
            "a newer version is told apart"
        );
    }

    #[test]
    fn an_account_in_use_is_refused() {
        let dir = TempDir::new().expect("isolated account");
        let config = sp_config(&dir);
        let mut account = new_account_offline(&config);
        assert!(account.is_ok(), "open account: {}", account.get_error());
        assert_eq!(
            new_account_offline(&config).load_failure(),
            AccountLoadFailure::Other,
            "an account in use is not corrupted"
        );
        assert!(
            recreate(dir.path().into(), NAME).is_err(),
            "an account in use is not recreated"
        );
        assert_eq!(account.shutdown_backend(), "", "it closes");
    }
}
