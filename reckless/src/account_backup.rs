//! Backups of a built-in account (ws-plaude/silent#91): its BIP139 wallet backup document,
//! encrypted with BIP138 to a Multikey account's policy keys, any one of which opens it, or
//! to an SP account's scan secret.
//!
//! The document holds the account's descriptors, the receive and change indexes each one
//! handed out, the block SP scanning starts from or a Multikey account was created at, the
//! height it was synced to, every label, its transactions, a Multikey account's saved PSBTs
//! and its keys' devices, and in its `proprietary` object the servers, settings and state
//! only Reckless reads (`crate::backup_state`). It holds no signer secret: the keys stay in
//! Keys. Coins are not in it: a restored account finds them again by scanning. Signing
//! sessions are left out, and an unfinished MuSig2 round is started over, so a restore never
//! brings back nonces a signer already used.
//!
//! A restore reads, from the file's contents and in this order, BIP138(BIP139),
//! BIP138(descriptor), a plain BIP139 document, then a plain descriptor, and restores
//! what each carries: a descriptor alone restores the account scanning from the
//! network's default start.

use std::{collections::BTreeMap, path::Path, str::FromStr};

use bip138::{descriptor::dpk_to_root_pk, Content};
use bitcoin::{
    bip32::{ChildNumber, DerivationPath, Fingerprint},
    blockdata::constants::genesis_block,
    secp256k1::{PublicKey, Secp256k1},
    NetworkKind, Transaction,
};
use bwk::{
    bwk_descriptor::{musig::parse_musig_descriptor, spend::policy},
    bwk_electrum::scanner::ElectrumScanner,
    bwk_keys::musig::MusigKey,
};
use bwk_sp::{
    bwk_sign::{
        bwk_descriptor::sp_descriptor::SpDescriptor,
        hot_signer::HotSigner,
        miniscript::{
            descriptor::checksum::desc_checksum, Descriptor, DescriptorPublicKey, ForEachKey,
        },
    },
    receiver::scan_path,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    app_state::app_last_endpoint,
    backup::{encrypt_document, Encrypted, Item, Recipients},
    backup_state::{self, AccountTx, BackupPsbt, KeyState},
    bip139::{self, WalletBackup},
    config::{Config, DEFAULT_DUST_LIMIT},
    ffi::{
        AccountBackup, BackendServer, BackupBackend, BackupContents, BackupDropped, BackupEndpoint,
        BackupFailure, BackupRestore, BackupTip, LabelEditResult, LabelEntry, LabelKind, Network,
        SavedPsbtRecord,
    },
    keys::{DescriptorEntry, Error, KeyManager, KeyRecord, KeyStore, KEYS_DIR_NAME},
    musig::MUSIG_PLUGIN_ID,
    services::{FIRST_RECEIVE_INDEX, SEGWIT_KIND, TAPROOT_KIND},
    state_crypt::device_path,
};

const SP_PLUGIN_ID: &str = "sp";
/// The key of Reckless's own settings in a document's `proprietary` object. It keeps the
/// app's old name (ws-plaude/silent#113): it is in every backup written before the rename.
const PROPRIETARY_KEY: &str = "silent";
/// In that object: what Keys holds of the account's keys, by fingerprint, and the saved PSBTs.
const KEYS_ENTRY: &str = "keys";
const SAVED_PSBTS_ENTRY: &str = "saved_psbts";
/// The index of the xpub SP backups are encrypted to, under the app's own path.
const SP_BACKUP_KEY_INDEX: u32 = 0;
/// How many accounts' scan paths a backup that names no path is tried at: as many as the
/// common paths of BIP138.
const SCAN_ACCOUNTS: u32 = 10;

/// The BIP329 label types Reckless keeps, by the kind of what they label.
const BIP329_ADDRESS: &str = "addr";
const BIP329_OUTPUT: &str = "output";
const BIP329_TRANSACTION: &str = "tx";

/// The time between two blocks the proof of work aims at.
const BLOCK_SECONDS: u64 = 600;

/// The receive and change indexes the descriptor of one receive kind handed out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tip {
    /// The receive kind of its addresses (`SEGWIT_KIND`, `TAPROOT_KIND`).
    pub kind: String,
    /// The last index handed out, None when none is.
    pub receive: Option<u32>,
    pub change: Option<u32>,
}

/// A label, its kind the BIP329 type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    pub kind: String,
    pub id: String,
    pub text: String,
}

/// The state of an account its backup holds.
#[derive(Debug, Default)]
pub(crate) struct AccountState {
    /// The block it is scanned from.
    pub(crate) first_block: Option<u32>,
    /// The height it is synced to.
    pub(crate) last_height: Option<u32>,
    pub(crate) tips: Vec<Tip>,
    pub(crate) labels: Vec<Label>,
    pub(crate) transactions: Vec<AccountTx>,
    pub(crate) psbts: Vec<SavedPsbtRecord>,
}

/// The state of a backup put in the account restored from it.
#[derive(Debug, Clone, Default)]
pub(crate) struct RestoredState {
    pub(crate) tips: Vec<Tip>,
    pub(crate) labels: Vec<Label>,
    pub(crate) transactions: Vec<Transaction>,
    pub(crate) psbts: Vec<BackupPsbt>,
}

/// The settings only Reckless reads, in the document's `proprietary` object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct Settings {
    plugin_id: String,
    blindbit_url: String,
    electrum_url: String,
    verify_certificate: Option<bool>,
    dust_limit: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    path_names: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    allow_locked_paths: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    allow_coin_paths: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    blockchain_backend: Option<BackendSettings>,
}

/// The blockchain backend plugin a Multikey account syncs from. It holds no secret: the
/// plugin declares which of its endpoints a backup may hold, and nothing else of the
/// plugin's is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BackendSettings {
    module_id: String,
    plugin_id: String,
    name: String,
    endpoints: Vec<BackendEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BackendEndpoint {
    id: String,
    url: String,
    verify_certificate: bool,
}

/// The entry `key` of a `proprietary` object, None when missing or malformed: what one
/// entry holds never keeps a backup from restoring.
fn entry<T: DeserializeOwned>(object: &Value, key: &str) -> Option<T> {
    serde_json::from_value(object.get(key)?.clone()).ok()
}

impl Settings {
    fn read(settings: &Value) -> Self {
        Self {
            plugin_id: entry(settings, "plugin_id").unwrap_or_default(),
            blindbit_url: entry(settings, "blindbit_url").unwrap_or_default(),
            electrum_url: entry(settings, "electrum_url").unwrap_or_default(),
            verify_certificate: entry(settings, "verify_certificate"),
            dust_limit: entry(settings, "dust_limit"),
            path_names: entry(settings, "path_names").unwrap_or_default(),
            allow_locked_paths: entry(settings, "allow_locked_paths").unwrap_or_default(),
            allow_coin_paths: entry(settings, "allow_coin_paths").unwrap_or_default(),
            blockchain_backend: settings
                .get("blockchain_backend")
                .and_then(BackendSettings::read),
        }
    }
}

/// Whether `url` may carry credentials: a user and password, or a query, where a server
/// takes an API key. A path carries none.
fn may_carry_credentials(url: &str) -> bool {
    !Path::new(url).is_absolute() && url.contains(['@', '?'])
}

impl BackendSettings {
    /// None for the built-in Electrum, whose server the settings hold.
    fn new(backend: &BackupBackend) -> Option<Self> {
        if backend.module_id.is_empty() {
            return None;
        }
        Some(Self {
            module_id: backend.module_id.clone(),
            plugin_id: backend.plugin_id.clone(),
            name: backend.name.clone(),
            endpoints: backend
                .endpoints
                .iter()
                .filter(|endpoint| !may_carry_credentials(&endpoint.url))
                .map(|endpoint| BackendEndpoint {
                    id: endpoint.id.clone(),
                    url: endpoint.url.clone(),
                    verify_certificate: endpoint.verify_certificate,
                })
                .collect(),
        })
    }

    fn read(backend: &Value) -> Option<Self> {
        let module_id = entry::<String>(backend, "module_id").filter(|id| !id.is_empty())?;
        let endpoints = entry::<Vec<Value>>(backend, "endpoints").unwrap_or_default();
        Some(Self {
            plugin_id: entry(backend, "plugin_id").unwrap_or_default(),
            name: entry(backend, "name")
                .filter(|name: &String| !name.is_empty())
                .unwrap_or_else(|| module_id.clone()),
            endpoints: endpoints.iter().filter_map(BackendEndpoint::read).collect(),
            module_id,
        })
    }

    fn contents(&self) -> BackupBackend {
        BackupBackend {
            module_id: self.module_id.clone(),
            plugin_id: self.plugin_id.clone(),
            name: self.name.clone(),
            endpoints: self
                .endpoints
                .iter()
                .map(|endpoint| BackupEndpoint {
                    id: endpoint.id.clone(),
                    url: endpoint.url.clone(),
                    verify_certificate: endpoint.verify_certificate,
                })
                .collect(),
        }
    }
}

impl BackendEndpoint {
    fn read(endpoint: &Value) -> Option<Self> {
        Some(Self {
            id: entry(endpoint, "id")?,
            url: entry(endpoint, "url")?,
            verify_certificate: entry(endpoint, "verify_certificate").unwrap_or(true),
        })
    }
}

/// Why a backup was not made, read or restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// None of the formats a restore reads.
    Unknown(String),
    /// A backup in one of them, damaged.
    Malformed(String),
    /// Encrypted, and none of the keys given opens it: the paths of the keys that may.
    Locked(Vec<DerivationPath>),
    InvalidXpub(String),
    InvalidMnemonic,
    /// Decrypted, but it holds neither a BIP139 document nor a descriptor.
    UnsupportedContent,
    /// Its descriptor is none a Reckless account takes.
    InvalidDescriptor(String),
    /// For another kind of account, or on a network Reckless has not.
    Unsupported(String),
    /// An account of that name exists: a restore never replaces one.
    Exists(String),
    Other(String),
}

impl Failure {
    fn kind(&self) -> BackupFailure {
        match self {
            Self::Unknown(_) => BackupFailure::Unknown,
            Self::Malformed(_) => BackupFailure::Malformed,
            Self::Locked(_) => BackupFailure::Locked,
            Self::InvalidXpub(_) => BackupFailure::InvalidXpub,
            Self::InvalidMnemonic => BackupFailure::InvalidMnemonic,
            Self::UnsupportedContent => BackupFailure::UnsupportedContent,
            Self::InvalidDescriptor(_) => BackupFailure::InvalidDescriptor,
            Self::Unsupported(_) => BackupFailure::Unsupported,
            Self::Exists(_) => BackupFailure::Exists,
            Self::Other(_) => BackupFailure::Other,
        }
    }

    fn message(&self) -> String {
        match self {
            Self::Unknown(error) => format!(
                "Not a backup Reckless reads ({error}): expected a BIP138 encrypted backup of a \
                 BIP139 wallet backup or of a descriptor, a BIP139 wallet backup or a descriptor"
            ),
            Self::Malformed(error) => format!("A damaged backup: {error}"),
            Self::Locked(_) => "None of the keys given opens this backup".into(),
            Self::InvalidXpub(xpub) => format!("Invalid xpub: {xpub}"),
            Self::InvalidMnemonic => "Invalid mnemonic".into(),
            Self::UnsupportedContent => {
                "The backup is decrypted, but it holds neither a wallet backup nor a descriptor"
                    .into()
            }
            Self::InvalidDescriptor(error) => format!("Not a descriptor Reckless takes: {error}"),
            Self::Unsupported(error) | Self::Exists(error) | Self::Other(error) => error.clone(),
        }
    }

    /// The paths of a locked backup, written m/...
    fn derivation_paths(&self) -> Vec<String> {
        match self {
            Self::Locked(paths) => paths.iter().map(path_text).collect(),
            _ => vec![],
        }
    }
}

fn path_text(path: &DerivationPath) -> String {
    let text = path.to_string();
    if text.starts_with('m') {
        text
    } else {
        format!("m/{text}")
    }
}

// ===== Labels and tips =====

/// The label kind of a BIP329 type, None for a type Reckless does not keep.
fn label_kind(bip329: &str) -> Option<LabelKind> {
    match bip329 {
        BIP329_ADDRESS => Some(LabelKind::Address),
        BIP329_OUTPUT => Some(LabelKind::Outpoint),
        BIP329_TRANSACTION => Some(LabelKind::Transaction),
        _ => None,
    }
}

fn bip329_type(kind: LabelKind) -> &'static str {
    match kind {
        LabelKind::Address => BIP329_ADDRESS,
        LabelKind::Outpoint => BIP329_OUTPUT,
        _ => BIP329_TRANSACTION,
    }
}

pub(crate) fn labels_of(entries: Vec<LabelEntry>) -> Vec<Label> {
    entries
        .into_iter()
        .map(|entry| Label {
            kind: bip329_type(entry.kind).into(),
            id: entry.id,
            text: entry.text,
        })
        .collect()
}

/// The receive kind of a descriptor's addresses, by its script.
fn tip_kind(descriptor: &str) -> String {
    match Descriptor::<DescriptorPublicKey>::from_str(descriptor) {
        Ok(Descriptor::Wpkh(_)) => SEGWIT_KIND.into(),
        _ => TAPROOT_KIND.into(),
    }
}

/// Whether `descriptor` is a wsh(), whose tip is kept under the Taproot kind as any Multikey one.
fn is_wsh(descriptor: &str) -> bool {
    matches!(
        Descriptor::<DescriptorPublicKey>::from_str(descriptor),
        Ok(Descriptor::Wsh(_))
    )
}

/// How many addresses a branch handed out, the first at index `first` and the last at `last`.
fn handed_out(first: u32, last: Option<u32>) -> u32 {
    last.map_or(0, |index| index.saturating_add(1).saturating_sub(first))
}

/// The indexes `scanner` handed out.
pub(crate) fn scanner_tip(scanner: &ElectrumScanner) -> Tip {
    let (receive, change) = scanner.generated_addresses();
    Tip {
        kind: tip_kind(&scanner.descriptor().to_string()),
        receive: receive.last().map(|entry| entry.index),
        change: change.last().map(|entry| entry.index),
    }
}

/// Moves `scanner` to the indexes of the tip in `tips` of its receive kind, and saves
/// them.
pub(crate) fn restore_scanner_tip(scanner: &ElectrumScanner, tips: &[Tip]) -> Result<(), String> {
    let kind = tip_kind(&scanner.descriptor().to_string());
    let Some(tip) = tips.iter().find(|tip| tip.kind == kind) else {
        return Ok(());
    };
    let mut coins = scanner.coin_store().lock().map_err(|e| e.to_string())?;
    let persisted = {
        let addresses = coins.address_store();
        let mut addresses = addresses.lock().map_err(|e| e.to_string())?;
        if let Some(index) = tip.receive {
            addresses.update_recv(index);
        }
        if let Some(index) = tip.change {
            addresses.update_change(index);
        }
        addresses.try_persist()
    };
    // The coin view follows the new address entries.
    coins.generate();
    persisted.map_err(|e| e.to_string())
}

/// Puts `labels` in an account through `set`, which saves each one.
pub(crate) fn restore_labels(
    labels: &[Label],
    set: impl Fn(LabelKind, String, String) -> LabelEditResult,
) -> Result<(), String> {
    for label in labels {
        let Some(kind) = label_kind(&label.kind) else {
            return Err(format!("Unknown label kind '{}'", label.kind));
        };
        let result = set(kind, label.id.clone(), label.text.clone());
        if !result.is_ok {
            return Err(result.error);
        }
    }
    Ok(())
}

// ===== Networks =====

fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bitcoin",
        Network::Testnet => "testnet3",
        Network::Signet => "signet",
        _ => "regtest",
    }
}

fn network_of(name: &str) -> Result<Network, Failure> {
    match name {
        "bitcoin" => Ok(Network::Bitcoin),
        "testnet3" => Ok(Network::Testnet),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(Failure::Unsupported(format!(
            "This backup is of the '{other}' network, which Reckless has not"
        ))),
    }
}

/// The height of a block at or before `time`, estimated from the network's genesis block at
/// ten minutes a block, as BIP139 allows for `birth_block`. None on a network whose blocks
/// do not keep ahead of that pace: the estimate could be past the true height.
fn birth_block(network: Network, time: u64) -> Option<u32> {
    if ![Network::Bitcoin, Network::Testnet].contains(&network) {
        return None;
    }
    let genesis = genesis_block(bitcoin::Network::from(network)).header.time;
    u32::try_from(time.checked_sub(u64::from(genesis))? / BLOCK_SECONDS).ok()
}

/// A block at or before the first that can pay the Multikey account of `config`: its birthday,
/// or its first coin's height `first_coin` when that is lower. The genesis block when it
/// records neither.
pub(crate) fn multikey_birth_block(config: &Config, first_coin: Option<u32>) -> u32 {
    let birthday = config.birthday_height.or_else(|| {
        config
            .birthday_time
            .and_then(|time| birth_block(config.network, time))
    });
    birthday.into_iter().chain(first_coin).min().unwrap_or(0)
}

/// The network a descriptor's keys are of, when they tell it: only mainnet keys name
/// their network, test keys are the same on every test network.
fn network_of_keys(descriptor: &str) -> Option<Network> {
    let kind = if let Ok(sp) = SpDescriptor::from_str(descriptor) {
        sp.network_kind()
    } else {
        let parsed = parse_musig_descriptor(descriptor).ok()?;
        let mut kind = None;
        parsed.for_each_key(|key| {
            let keys = match key {
                MusigKey::Plain(k) => vec![k],
                MusigKey::Musig(aggregate) => aggregate.cosigners().iter().collect(),
            };
            for key in keys {
                if let DescriptorPublicKey::XPub(xpub) = key {
                    kind = Some(xpub.xkey.network);
                }
            }
            true
        });
        kind?
    };
    (kind == NetworkKind::Main).then_some(Network::Bitcoin)
}

// ===== Backup =====

/// What the backup of an account is encrypted to: the 32-byte BIP138 keys, the paths a
/// restore asks for them at, and the key expressions left out of them.
struct Keying {
    keys: Zeroizing<Vec<[u8; 32]>>,
    paths: Vec<DerivationPath>,
    excluded: Vec<String>,
}

/// A Multikey account's backup is encrypted to its policy's keys, as BIP138 picks them.
fn policy_keying(descriptor: &str) -> Result<Keying, String> {
    let mut recipients = Recipients::default();
    recipients.add_descriptor(descriptor)?;
    recipients.drop_exposed();
    Ok(Keying {
        keys: Zeroizing::new(recipients.bip138_keys()),
        paths: recipients.derivation_paths(),
        excluded: recipients.excluded().to_vec(),
    })
}

/// The path of the xpub an SP account's backup is also encrypted to, beside its scan secret.
/// Under the app's own path, as the state's unlock key: no wallet exports it, unlike an
/// account's xpub.
fn sp_backup_key() -> Result<DerivationPath, String> {
    device_path(SP_BACKUP_KEY_INDEX)
}

pub fn sp_backup_key_path() -> String {
    sp_backup_key()
        .map(|path| path_text(&path))
        .unwrap_or_default()
}

/// An SP account's backup is encrypted to its scan secret, and to its key's xpub at
/// `sp_backup_key()` once Keys holds it, which any device of the seed gives. It names that
/// path alone: one in a BIP138 header is that of a public key.
/// The backup carries the scan secret (in the sp() descriptor) and is keyed by it: a
/// knowing departure from BIP138, which asks to remove private material and to key by
/// public keys. Unlike the spend key, which the SP address shows, and the sub-accounts'
/// xpubs, shared more widely, the scan secret only opens it for whoever can already see
/// the account's payments.
fn scan_keying(config: &Config) -> Result<Keying, String> {
    let sp = SpDescriptor::from_str(&config.descriptor).map_err(|e| e.to_string())?;
    let scan = sp
        .scan_secret_key(&Secp256k1::new())
        .map_err(|e| e.to_string())?;
    let mut keying = Keying {
        keys: Zeroizing::new(vec![scan.secret_bytes()]),
        paths: vec![],
        excluded: vec![],
    };
    let Some((fingerprint, _)) = sp.origin() else {
        return Ok(keying);
    };
    let path = sp_backup_key()?;
    let xpub = key_store(config).load(fingerprint).ok().and_then(|record| {
        let mut entries = record.xpubs.into_iter();
        entries.find(|entry| entry.path == path)
    });
    match xpub {
        Some(entry) => {
            keying.keys.push(xonly(&entry.xpub.public_key));
            keying.paths.push(path);
        }
        None => keying.excluded.push(format!("[{fingerprint}/{path}]")),
    }
    Ok(keying)
}

fn keying(config: &Config) -> Result<Keying, String> {
    if config.plugin_id == MUSIG_PLUGIN_ID {
        policy_keying(&config.descriptor)
    } else {
        scan_keying(config)
    }
}

fn settings_of(config: &Config, backend: &BackupBackend) -> Settings {
    Settings {
        plugin_id: config.plugin_id.clone(),
        blindbit_url: config.blindbit_url.clone(),
        electrum_url: config.electrum_url.clone(),
        verify_certificate: Some(config.verify_certificate),
        dust_limit: config.dust_limit,
        path_names: config.path_names.clone(),
        allow_locked_paths: config.allow_locked_paths,
        allow_coin_paths: config.allow_coin_paths,
        blockchain_backend: BackendSettings::new(backend),
    }
}

/// An account of the document holding a BIP380 descriptor, with the indexes of its tip.
fn bip380_account(descriptor: &str, tip: Option<&Tip>) -> bip139::Account {
    bip139::Account {
        receive_index: tip.and_then(|tip| tip.receive),
        change_index: tip.and_then(|tip| tip.change),
        ..bip139::Account::new(bip139::TYPE_BIP380, descriptor)
    }
}

fn key_store(config: &Config) -> KeyStore {
    KeyStore::new(config.data_dir.join(KEYS_DIR_NAME), config.network.into())
}

/// What Keys holds of the account's keys, by fingerprint. One that cannot be read is left
/// out: it keeps no account from being backed up.
fn key_records(config: &Config) -> Vec<(String, KeyRecord)> {
    let store = key_store(config);
    let mut records = vec![];
    for fingerprint in signers(config) {
        let Ok(parsed) = Fingerprint::from_str(&fingerprint) else {
            continue;
        };
        match store.load(parsed) {
            Ok(record) => records.push((fingerprint, record)),
            Err(Error::NotFound(_)) => {}
            Err(e) => log::warn!("backup: key {fingerprint} is left out: {e}"),
        }
    }
    records
}

/// The descriptors of the account a device may have registered.
fn account_descriptors(config: &Config) -> [&str; 3] {
    [
        &config.descriptor,
        &config.segwit_descriptor,
        &config.taproot_descriptor,
    ]
}

/// Adds to `document` the alias the devices know each account by, as its name, and the
/// proofs of their registrations, which only hold for it. Returns the entry each key's
/// signer names, by fingerprint, with its descriptor's checksum.
fn add_registrations(
    document: &mut WalletBackup,
    records: &[(String, KeyRecord)],
) -> Result<BTreeMap<String, (DescriptorEntry, String)>, String> {
    let mut signers = BTreeMap::new();
    for account in &mut document.accounts {
        let Some(descriptor) = account.descriptor.as_str().map(str::to_string) else {
            continue;
        };
        let entries: Vec<(&String, &KeyRecord, &DescriptorEntry)> = records
            .iter()
            .filter_map(|(fingerprint, record)| {
                let mut entries = record.descriptors.iter();
                let entry = entries.find(|entry| entry.descriptor == descriptor)?;
                Some((fingerprint, record, entry))
            })
            .collect();
        let registered =
            |entry: &DescriptorEntry| entry.hmac.is_some() || entry.stored || entry.proof.is_some();
        // The keys may know it by several aliases: an account has one name.
        let Some(alias) = entries
            .iter()
            .find(|(_, _, entry)| registered(entry))
            .or(entries.first())
            .map(|(_, _, entry)| entry.alias.clone())
        else {
            continue;
        };
        let body = descriptor
            .rsplit_once('#')
            .map_or(descriptor.as_str(), |(body, _)| body);
        let checksum = desc_checksum(body).map_err(|e| e.to_string())?;
        for (fingerprint, record, entry) in entries {
            if entry.alias != alias || !registered(entry) {
                continue;
            }
            let proofs: Vec<Value> = backup_state::registration_proofs(entry, &record.devices)
                .into_iter()
                .map(|proof| serde_json::json!([descriptor, proof]))
                .collect();
            if !proofs.is_empty() {
                account.keys[fingerprint]["key"] = fingerprint.as_str().into();
                account.keys[fingerprint]["proof_of_registration"] = proofs.into();
            }
            // BIP139 gives a device one descriptor: the first account's.
            signers
                .entry(fingerprint.clone())
                .or_insert_with(|| (entry.clone(), checksum.clone()));
        }
        account.name = Some(alias);
    }
    Ok(signers)
}

/// Adds to `document` what Keys holds of the account's keys: their names in its first
/// account, their registrations, their devices as BIP139 signers. Returns what only Reckless
/// reads of them.
fn add_keys(
    document: &mut WalletBackup,
    config: &Config,
) -> Result<serde_json::Map<String, Value>, String> {
    let mut signers = vec![];
    let mut states = serde_json::Map::new();
    let records = key_records(config);
    let registrations = add_registrations(document, &records)?;
    for (fingerprint, record) in records {
        if !record.alias.is_empty() {
            let keys = &mut document.accounts[0].keys;
            keys[&fingerprint]["key"] = fingerprint.as_str().into();
            keys[&fingerprint]["alias"] = record.alias.as_str().into();
        }
        let state = KeyState::of(&record, &account_descriptors(config));
        if state.is_empty() {
            continue;
        }
        if !state.devices.is_empty() {
            let registration = registrations
                .get(&fingerprint)
                .map(|(entry, checksum)| (entry, checksum.as_str()));
            signers.push(backup_state::signer_object(
                &fingerprint,
                &state.devices,
                registration,
            ));
        }
        let state = serde_json::to_value(&state).map_err(|e| e.to_string())?;
        states.insert(fingerprint, state);
    }
    if !signers.is_empty() {
        document.signers = signers.into();
    }
    Ok(states)
}

/// The keys of `entries`, as an account lists what it has in one of the wallet's objects.
fn ids(entries: &serde_json::Map<String, Value>) -> Value {
    entries.keys().map(String::as_str).collect()
}

/// Adds the account's transactions and saved PSBTs to `document`, on its first account.
fn add_transactions(
    document: &mut WalletBackup,
    transactions: &[AccountTx],
    psbts: &[SavedPsbtRecord],
) -> Result<(), String> {
    let transactions = backup_state::transactions_object(transactions);
    if !transactions.is_empty() {
        document.accounts[0].transactions = ids(&transactions);
        document.transactions = transactions.into();
    }
    let psbts = backup_state::psbts_object(psbts)?;
    if !psbts.is_empty() {
        document.accounts[0].psbts = ids(&psbts);
        document.psbts = psbts.into();
    }
    Ok(())
}

/// The BIP139 document of the account `config` describes: an SP account first, its
/// sub-accounts after it, or a Multikey account's policy. Every label, transaction and PSBT
/// goes on the first.
fn document(
    config: &Config,
    backend: &BackupBackend,
    state: AccountState,
) -> Result<WalletBackup, String> {
    let AccountState {
        first_block,
        last_height,
        tips,
        labels,
        transactions,
        psbts,
    } = state;
    let tip = |kind: &str| tips.iter().find(|tip| tip.kind == kind);
    let mut accounts = if config.plugin_id == MUSIG_PLUGIN_ID {
        vec![bip139::Account {
            birth_block: first_block,
            last_height,
            ..bip380_account(&config.descriptor, tip(TAPROOT_KIND))
        }]
    } else {
        let mut accounts = vec![bip139::Account {
            birth_block: first_block,
            last_height,
            ..bip139::Account::new(bip139::TYPE_BIP392, &config.descriptor)
        }];
        for (descriptor, kind) in [
            (&config.segwit_descriptor, SEGWIT_KIND),
            (&config.taproot_descriptor, TAPROOT_KIND),
        ] {
            if !descriptor.is_empty() {
                accounts.push(bip380_account(descriptor, tip(kind)));
            }
        }
        accounts
    };
    if !labels.is_empty() {
        accounts[0].labels = Some(
            labels
                .into_iter()
                .map(|label| bip139::Label {
                    kind: label.kind,
                    reference: label.id,
                    label: Some(label.text),
                })
                .collect(),
        );
    }
    let mut document = WalletBackup {
        name: Some(config.account_name.clone()),
        exporter: Some(format!("Reckless {}", env!("CARGO_PKG_VERSION"))),
        ..WalletBackup::new(network_name(config.network).into(), accounts)
    };
    let psbts = backup_state::saved_for_backup(&psbts);
    add_transactions(&mut document, &transactions, &psbts)?;
    let mut settings =
        serde_json::to_value(settings_of(config, backend)).map_err(|e| e.to_string())?;
    let keys = add_keys(&mut document, config)?;
    if !keys.is_empty() {
        settings[KEYS_ENTRY] = keys.into();
    }
    if !psbts.is_empty() {
        settings[SAVED_PSBTS_ENTRY] = serde_json::to_value(psbts).map_err(|e| e.to_string())?;
    }
    document.proprietary = Some(serde_json::json!({ PROPRIETARY_KEY: settings }));
    Ok(document)
}

/// The backup of the account `config` describes, synced from `backend`, with the state the
/// account holds, and the key expressions it is not encrypted to, whose holders cannot open
/// it with them.
pub(crate) fn backup(
    config: &Config,
    backend: &BackupBackend,
    state: AccountState,
) -> Result<(Vec<u8>, Vec<String>), String> {
    let document = document(config, backend, state)?;
    let json = Zeroizing::new(serde_json::to_vec(&document).map_err(|e| e.to_string())?);
    let keying = keying(config)?;
    let bytes = encrypt_document(&json, keying.keys.to_vec(), &keying.paths)?;
    Ok((bytes, keying.excluded))
}

pub(crate) fn backup_result(result: Result<(Vec<u8>, Vec<String>), String>) -> AccountBackup {
    match result {
        Ok((bytes, excluded)) => AccountBackup {
            is_ok: true,
            error: String::new(),
            bytes,
            excluded,
        },
        Err(error) => AccountBackup {
            is_ok: false,
            error,
            bytes: vec![],
            excluded: vec![],
        },
    }
}

// ===== Reading =====

/// What a backup file holds, once decrypted.
#[derive(Debug, Clone)]
enum Plaintext {
    Document(Box<WalletBackup>),
    Descriptor(String),
}

/// Whether `text` is a descriptor a Reckless account takes: an sp() one, or a policy.
fn is_descriptor(text: &str) -> bool {
    SpDescriptor::from_str(text).is_ok() || parse_musig_descriptor(text).is_ok()
}

fn xonly(key: &PublicKey) -> [u8; 32] {
    key.x_only_public_key().0.serialize()
}

/// The BIP138 key `key` gives: the scan secret of an sp() descriptor, a key's answer when
/// asked for its silent payment account, or the root of an xpub, with or without origin
/// and derivation.
fn given_key(key: &str) -> Result<[u8; 32], Failure> {
    if let Ok(sp) = SpDescriptor::from_str(key.trim()) {
        return sp
            .scan_secret_key(&Secp256k1::new())
            .map(|scan| scan.secret_bytes())
            .map_err(|e| Failure::InvalidDescriptor(e.to_string()));
    }
    DescriptorPublicKey::from_str(key.trim())
        .ok()
        .and_then(|key| dpk_to_root_pk(&key).ok())
        .map(|key| xonly(&key))
        .ok_or_else(|| Failure::InvalidXpub(key.into()))
}

/// Whether `path` is the BIP352 scan path of an account, `352'/coin'/account'/1'/0`.
fn is_scan_path(path: &DerivationPath) -> bool {
    let steps: Vec<ChildNumber> = path.into_iter().copied().collect();
    let [purpose, coin, account, _, _] = steps.as_slice() else {
        return false;
    };
    let network = match coin {
        ChildNumber::Hardened { index: 0 } => bitcoin::Network::Bitcoin,
        _ => bitcoin::Network::Testnet,
    };
    *purpose == ChildNumber::Hardened { index: 352 }
        && coin.is_hardened()
        && scan_path(network, *account) == *path
}

/// The BIP138 keys of `mnemonic` at `paths`, none for an empty mnemonic: its scan secret
/// at a BIP352 scan path, its x-only public key elsewhere.
fn mnemonic_keys(
    mnemonic: &str,
    paths: &[DerivationPath],
) -> Result<Zeroizing<Vec<[u8; 32]>>, Failure> {
    if mnemonic.trim().is_empty() {
        return Ok(Zeroizing::new(vec![]));
    }
    // A key does not depend on the network the signer is made for.
    let signer = HotSigner::new_from_mnemonics(bitcoin::Network::Bitcoin, mnemonic.trim())
        .map_err(|_| Failure::InvalidMnemonic)?;
    Ok(Zeroizing::new(
        paths
            .iter()
            .map(|path| {
                if is_scan_path(path) {
                    signer.private_key_at(path).secret_bytes()
                } else {
                    xonly(&signer.public_key_at(path))
                }
            })
            .collect(),
    ))
}

/// The BIP139 document or the descriptor the decrypted `items` hold, in that order.
fn decrypted(items: Vec<Item>) -> Result<Plaintext, Failure> {
    if let Some((_, bytes)) = items
        .iter()
        .find(|(content, _)| *content == Content::Bip139)
    {
        return WalletBackup::parse(bytes)
            .map(|document| Plaintext::Document(Box::new(document)))
            .map_err(Failure::Malformed);
    }
    let Some((_, bytes)) = items
        .iter()
        .find(|(content, _)| *content == Content::Bip380)
    else {
        return Err(Failure::UnsupportedContent);
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Failure::InvalidDescriptor(e.to_string()))?
        .trim();
    if is_descriptor(text) {
        Ok(Plaintext::Descriptor(text.into()))
    } else {
        Err(Failure::InvalidDescriptor(text.into()))
    }
}

/// The paths of the keys that may open `encrypted`: the ones it names, else the common ones
/// of BIP138 and the scan paths, as an SP account's backup may name none.
fn lookup_paths(encrypted: &Encrypted) -> Vec<DerivationPath> {
    let mut paths = encrypted.lookup_paths();
    if !encrypted.names_paths() {
        for network in [bitcoin::Network::Bitcoin, bitcoin::Network::Testnet] {
            paths.extend(
                (0..SCAN_ACCOUNTS).map(|index| scan_path(network, ChildNumber::Hardened { index })),
            );
        }
    }
    paths
}

fn open_encrypted(
    encrypted: &Encrypted,
    keys: &[String],
    mnemonic: &str,
) -> Result<Plaintext, Failure> {
    let paths = lookup_paths(encrypted);
    let mut keys = Zeroizing::new(
        keys.iter()
            .map(|key| given_key(key))
            .collect::<Result<Vec<_>, _>>()?,
    );
    keys.extend(mnemonic_keys(mnemonic, &paths)?.iter());
    match encrypted.open(&keys).map_err(Failure::Malformed)? {
        Some(items) => decrypted(items),
        None => Err(Failure::Locked(paths)),
    }
}

/// A plain BIP139 document, or a plain descriptor.
fn read_plain(bytes: &[u8]) -> Result<Plaintext, Failure> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Failure::Unknown("not text".into()))?
        .trim();
    if text.starts_with('{') {
        return WalletBackup::parse(text.as_bytes())
            .map(|document| Plaintext::Document(Box::new(document)))
            .map_err(Failure::Unknown);
    }
    if is_descriptor(text) {
        Ok(Plaintext::Descriptor(text.into()))
    } else {
        Err(Failure::Unknown(
            "neither a wallet backup nor a descriptor".into(),
        ))
    }
}

/// What the backup `bytes` holds, an encrypted one opened with `keys` or `mnemonic`.
fn open(bytes: &[u8], keys: &[String], mnemonic: &str) -> Result<Plaintext, Failure> {
    match Encrypted::read(bytes) {
        Some(encrypted) => open_encrypted(&encrypted.map_err(Failure::Malformed)?, keys, mnemonic),
        None => read_plain(bytes),
    }
}

// ===== Restorable =====

/// What a backup restores: the account and the state put in it.
#[derive(Debug, Clone, Default)]
struct Restorable {
    plugin_id: String,
    /// Empty when the backup names no account.
    name: String,
    /// None when neither the backup nor its keys tell the network.
    network: Option<Network>,
    descriptor: String,
    segwit_descriptor: String,
    taproot_descriptor: String,
    settings: Settings,
    scan_start: Option<u32>,
    /// The first block that can pay a Multikey account.
    birthday_height: Option<u32>,
    state: RestoredState,
    /// How many of its PSBTs cannot be read.
    unread_psbts: u32,
    /// The names of the keys, by fingerprint.
    key_names: Vec<(String, String)>,
    /// The devices and registrations of the keys, by fingerprint.
    key_states: BTreeMap<String, KeyState>,
    dropped: BackupDropped,
}

/// The kind of account `descriptor` is of.
fn plugin_of(descriptor: &str) -> &'static str {
    if SpDescriptor::from_str(descriptor).is_ok() {
        SP_PLUGIN_ID
    } else {
        MUSIG_PLUGIN_ID
    }
}

/// The descriptor of each account of a document.
fn descriptors(document: &WalletBackup) -> Result<Vec<&str>, Failure> {
    document
        .accounts
        .iter()
        .map(|account| account.descriptor_text().map_err(Failure::Unsupported))
        .collect()
}

/// The tip an account of a document names, None when it names no index.
fn account_tip(account: &bip139::Account, descriptor: &str) -> Option<Tip> {
    if account.receive_index.is_none() && account.change_index.is_none() {
        return None;
    }
    Some(Tip {
        kind: tip_kind(descriptor),
        receive: account.receive_index,
        change: account.change_index,
    })
}

/// An SP account and its sub-accounts: one sp() account, at most one segwit and one
/// taproot account beside it.
fn sp_accounts(document: &WalletBackup, restorable: &mut Restorable) -> Result<(), Failure> {
    for (account, descriptor) in document.accounts.iter().zip(descriptors(document)?) {
        if SpDescriptor::from_str(descriptor).is_ok() {
            if !restorable.descriptor.is_empty() {
                return Err(Failure::Unsupported(
                    "This backup holds more than one silent payment account".into(),
                ));
            }
            restorable.descriptor = descriptor.into();
            restorable.scan_start = account.birth_block;
            continue;
        }
        let slot = match Descriptor::<DescriptorPublicKey>::from_str(descriptor) {
            Ok(Descriptor::Wpkh(_)) => &mut restorable.segwit_descriptor,
            Ok(Descriptor::Tr(_)) => &mut restorable.taproot_descriptor,
            _ => {
                return Err(Failure::InvalidDescriptor(format!(
                    "{descriptor}: not a sub-account of a silent payment account"
                )))
            }
        };
        if !slot.is_empty() {
            return Err(Failure::Unsupported(
                "This backup holds two sub-accounts of the same kind".into(),
            ));
        }
        *slot = descriptor.into();
        let tip = account_tip(account, descriptor);
        restorable.state.tips.extend(tip);
    }
    Ok(())
}

/// Refuses a Multikey `descriptor` whose spend paths cannot be listed: only what one of them
/// needs can be signed. A tr() lists its leaves whatever they hold.
fn readable_paths(descriptor: &str) -> Result<(), Failure> {
    let parsed = parse_musig_descriptor(descriptor)
        .map_err(|e| Failure::InvalidDescriptor(e.to_string()))?;
    if !matches!(parsed, Descriptor::Tr(_)) {
        policy::paths(&parsed).map_err(|e| Failure::InvalidDescriptor(e.to_string()))?;
    }
    Ok(())
}

/// A Multikey account: one policy account.
fn multikey_account(document: &WalletBackup, restorable: &mut Restorable) -> Result<(), Failure> {
    let descriptors = descriptors(document)?;
    let ([account], [descriptor]) = (document.accounts.as_slice(), descriptors.as_slice()) else {
        return Err(Failure::Unsupported(
            "A Multikey backup holds one account".into(),
        ));
    };
    readable_paths(descriptor)?;
    restorable.descriptor = (*descriptor).into();
    restorable.birthday_height = account.birth_block;
    restorable
        .state
        .tips
        .extend(account_tip(account, descriptor));
    Ok(())
}

fn from_document(document: WalletBackup) -> Result<Restorable, Failure> {
    let own = document
        .proprietary
        .as_ref()
        .and_then(|proprietary| proprietary.get(PROPRIETARY_KEY));
    let own_keys = own.and_then(|own| own.get(KEYS_ENTRY));
    let settings = own.map(Settings::read).unwrap_or_default();
    let plugin_id = if settings.plugin_id.is_empty() {
        let any_sp = descriptors(&document)?
            .iter()
            .any(|descriptor| plugin_of(descriptor) == SP_PLUGIN_ID);
        if any_sp {
            SP_PLUGIN_ID
        } else {
            MUSIG_PLUGIN_ID
        }
        .to_string()
    } else {
        settings.plugin_id.clone()
    };
    let mut restorable = Restorable {
        plugin_id,
        name: document
            .name
            .clone()
            .or_else(|| document.accounts[0].name.clone())
            .unwrap_or_default(),
        settings,
        dropped: BackupDropped {
            registrations: document.has_registrations()
                && own_keys.is_none()
                && backup_state::registered_alias(&document).is_none(),
        },
        key_states: backup_state::key_states(&document, own_keys),
        ..Default::default()
    };
    match restorable.plugin_id.as_str() {
        SP_PLUGIN_ID => {
            sp_accounts(&document, &mut restorable)?;
        }
        MUSIG_PLUGIN_ID => {
            multikey_account(&document, &mut restorable)?;
        }
        other => {
            return Err(Failure::Unsupported(format!(
                "This backup is of a '{other}' account, which Reckless has not"
            )))
        }
    }
    if restorable.descriptor.is_empty() {
        return Err(Failure::Unsupported(
            "This backup holds no silent payment account".into(),
        ));
    }
    restorable.network = Some(network_of(&document.network)?);
    restorable.state.transactions = backup_state::confirmed_transactions(&document);
    (restorable.state.psbts, restorable.unread_psbts) =
        backup_state::backup_psbts(&document, own.and_then(|own| own.get(SAVED_PSBTS_ENTRY)));
    // BIP139 asks to keep what is supported: labels of other BIP329 types are dropped.
    for account in &document.accounts {
        for (fingerprint, alias) in account.key_aliases() {
            restorable
                .key_names
                .push((fingerprint.to_lowercase(), alias.trim().into()));
        }
        for label in account.labels.iter().flatten() {
            if let (Some(_), Some(text)) = (label_kind(&label.kind), &label.label) {
                restorable.state.labels.push(Label {
                    kind: label.kind.clone(),
                    id: label.reference.clone(),
                    text: text.clone(),
                });
            }
        }
    }
    Ok(restorable)
}

fn from_descriptor(descriptor: String) -> Restorable {
    Restorable {
        plugin_id: plugin_of(&descriptor).into(),
        network: network_of_keys(&descriptor),
        descriptor,
        ..Default::default()
    }
}

fn restorable(plaintext: Plaintext) -> Result<Restorable, Failure> {
    match plaintext {
        Plaintext::Document(document) => from_document(*document),
        Plaintext::Descriptor(descriptor) => {
            if plugin_of(&descriptor) == MUSIG_PLUGIN_ID {
                readable_paths(&descriptor)?;
            }
            Ok(from_descriptor(descriptor))
        }
    }
}

impl Restorable {
    /// The account's config, named `name` on `network`.
    fn config(&self, name: String, network: Network) -> Config {
        let mut config = Config::new(
            name,
            network,
            self.descriptor.clone(),
            self.settings.blindbit_url.clone(),
            self.settings.electrum_url.clone(),
            self.settings.dust_limit.or(Some(DEFAULT_DUST_LIMIT)),
        );
        config.segwit_descriptor = self.segwit_descriptor.clone();
        config.taproot_descriptor = self.taproot_descriptor.clone();
        config.verify_certificate = self.settings.verify_certificate.unwrap_or(true);
        config.plugin_id = self.plugin_id.clone();
        if self.plugin_id == SP_PLUGIN_ID {
            config.scan_start = self.scan_start;
        }
        config.birthday_height = self.birthday_height;
        config.path_names = self.settings.path_names.clone();
        config.allow_locked_paths = self.settings.allow_locked_paths;
        config.allow_coin_paths = self.settings.allow_coin_paths;
        config
    }
}

// ===== Inspection =====

/// The fingerprints of the keys that sign for the account, sorted.
fn signers(config: &Config) -> Vec<String> {
    let mut fingerprints = std::collections::BTreeSet::new();
    if config.plugin_id == MUSIG_PLUGIN_ID {
        fingerprints.extend(crate::musig::musig_descriptor_fingerprints(
            config.descriptor.clone(),
        ));
    } else if let Ok(SpDescriptor::Packed {
        origin: Some((fingerprint, _)),
        ..
    }) = SpDescriptor::from_str(&config.descriptor)
    {
        fingerprints.insert(fingerprint.to_string());
    }
    for sub_account in [&config.segwit_descriptor, &config.taproot_descriptor] {
        let Ok(descriptor) = Descriptor::<DescriptorPublicKey>::from_str(sub_account) else {
            continue;
        };
        descriptor.for_each_key(|key| {
            fingerprints.insert(key.master_fingerprint().to_string());
            true
        });
    }
    fingerprints.into_iter().collect()
}

fn contents(restorable: &Restorable) -> BackupContents {
    let network = restorable.network.unwrap_or(Network::Regtest);
    let config = restorable.config(restorable.name.clone(), network);
    let mut endpoints = vec![];
    for url in [&config.blindbit_url, &config.electrum_url] {
        if !url.is_empty() {
            endpoints.push(url.clone());
        }
    }
    BackupContents {
        is_ok: true,
        error: String::new(),
        failure: BackupFailure::None,
        plugin_id: config.plugin_id.clone(),
        account: config.account_name.clone(),
        network,
        network_known: restorable.network.is_some(),
        endpoints,
        backend: restorable
            .settings
            .blockchain_backend
            .as_ref()
            .map(BackendSettings::contents)
            .unwrap_or_default(),
        tips: restorable
            .state
            .tips
            .iter()
            .map(|tip| BackupTip {
                kind: if is_wsh(&restorable.descriptor) {
                    SEGWIT_KIND.into()
                } else {
                    tip.kind.clone()
                },
                receive: handed_out(FIRST_RECEIVE_INDEX, tip.receive),
                change: handed_out(0, tip.change),
            })
            .collect(),
        scan_start: restorable.scan_start.unwrap_or(0),
        labels: restorable.state.labels.len() as u32,
        transactions: restorable.state.transactions.len() as u32,
        devices: restorable
            .key_states
            .values()
            .map(|state| state.devices.len() as u32)
            .sum(),
        psbts: restorable.state.psbts.len() as u32 + restorable.unread_psbts,
        musig_restarted: restorable
            .state
            .psbts
            .iter()
            .any(BackupPsbt::restarts_musig),
        signers: signers(&config),
        dropped: restorable.dropped.clone(),
        derivation_paths: vec![],
    }
}

fn contents_failed(failure: Failure) -> BackupContents {
    BackupContents {
        is_ok: false,
        error: failure.message(),
        failure: failure.kind(),
        plugin_id: String::new(),
        account: String::new(),
        network: Network::Regtest,
        network_known: false,
        endpoints: vec![],
        backend: BackupBackend::default(),
        tips: vec![],
        scan_start: 0,
        labels: 0,
        transactions: 0,
        devices: 0,
        psbts: 0,
        musig_restarted: false,
        signers: vec![],
        dropped: BackupDropped::default(),
        derivation_paths: failure.derivation_paths(),
    }
}

/// What the backup `bytes` holds, an encrypted one opened with one of `keys` (xpubs, or
/// the sp() descriptor a key gives) or `mnemonic`, and
/// what restoring it needs. Refused as `Locked` when none of them opens it.
pub fn inspect_account_backup(bytes: &[u8], keys: Vec<String>, mnemonic: String) -> BackupContents {
    let mnemonic = Zeroizing::new(mnemonic);
    match open(bytes, &keys, &mnemonic).and_then(restorable) {
        Ok(restorable) => contents(&restorable),
        Err(failure) => contents_failed(failure),
    }
}

// ===== Restore =====

/// Saves each of `psbts` with `save`. How many are not: one the account cannot sign keeps no
/// account from being restored.
pub(crate) fn restore_psbts(
    psbts: &[BackupPsbt],
    save: impl Fn(&BackupPsbt) -> Result<(), String>,
) -> u32 {
    let mut refused = 0;
    for psbt in psbts {
        if let Err(e) = save(psbt) {
            log::warn!("restore: a PSBT is not saved: {e}");
            refused += 1;
        }
    }
    refused
}

/// Opens the restored account offline, puts the backup's state in it, then closes it,
/// flushing its stores. Returns how many PSBTs it did not take.
fn apply_state(config: &Config, state: &RestoredState) -> Result<u32, String> {
    if config.plugin_id == MUSIG_PLUGIN_ID {
        let mut account = crate::musig::new_musig_account_offline(config);
        if !account.is_ok() {
            return Err(account.get_error());
        }
        let applied = account.restore_state(state);
        let flushed = account.shutdown_backend();
        let refused = applied?;
        return if flushed.is_empty() {
            Ok(refused)
        } else {
            Err(flushed)
        };
    }
    let mut account = crate::account::new_account_offline(config);
    if !account.is_ok() {
        return Err(account.get_error());
    }
    let applied = account.restore_state(state);
    let flushed = account.shutdown_backend();
    let refused = applied?;
    if flushed.is_empty() {
        Ok(refused)
    } else {
        Err(flushed)
    }
}

/// Names the keys of the account as the backup does and gives them their devices and
/// registrations, in Keys or for when they are added. The account is restored whatever fails
/// here.
fn restore_keys(config: &Config, names: &[(String, String)], states: &BTreeMap<String, KeyState>) {
    if names.is_empty() && states.is_empty() {
        return;
    }
    let mut manager = match KeyManager::new(key_store(config), config.network.into()) {
        Ok(manager) => manager,
        Err(e) => {
            log::error!("restore: the keys are not restored: {e}");
            return;
        }
    };
    let signers = signers(config);
    for (fingerprint, alias) in names {
        // A backup names no key but its account's.
        if !signers.contains(fingerprint) {
            continue;
        }
        let named = Fingerprint::from_str(fingerprint)
            .map_err(|e| e.to_string())
            .and_then(|parsed| {
                manager
                    .restore_name(parsed, alias)
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = named {
            log::warn!("restore: key {fingerprint} is not named '{alias}': {e}");
        }
    }
    let descriptors = account_descriptors(config);
    for (fingerprint, state) in states {
        if !signers.contains(fingerprint) {
            continue;
        }
        // Nor does it register another account's descriptor.
        let registrations: Vec<_> = state
            .registrations
            .iter()
            .filter(|entry| descriptors.contains(&entry.descriptor.as_str()))
            .cloned()
            .collect();
        let restored = Fingerprint::from_str(fingerprint)
            .map_err(|e| e.to_string())
            .and_then(|parsed| {
                manager
                    .restore_devices(parsed, &state.devices, &registrations)
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = restored {
            log::warn!("restore: the devices of key {fingerprint} are not restored: {e}");
        }
    }
}

/// The servers a backup names, else the ones the last account of `network` used, as
/// account creation offers them.
fn fill_endpoints(config: &mut Config) -> Result<(), Failure> {
    if config.blindbit_url.is_empty() && config.plugin_id == SP_PLUGIN_ID {
        config.blindbit_url = app_last_endpoint(BackendServer::Blindbit, config.network);
        if config.blindbit_url.is_empty() {
            return Err(Failure::Other(format!(
                "This backup names no BlindBit server and no account on {} used one yet",
                network_name(config.network)
            )));
        }
    }
    if config.electrum_url.is_empty() {
        config.electrum_url = app_last_endpoint(BackendServer::Electrum, config.network);
    }
    Ok(())
}

fn restore(
    plugin_id: &str,
    bytes: &[u8],
    keys: &[String],
    mnemonic: &str,
    name: String,
    network: Network,
) -> Result<(String, u32), Failure> {
    let restorable = restorable(open(bytes, keys, mnemonic)?)?;
    if restorable.plugin_id != plugin_id {
        return Err(Failure::Unsupported(format!(
            "This backup is of a '{}' account, not a '{plugin_id}' one",
            restorable.plugin_id
        )));
    }
    if ![SP_PLUGIN_ID, MUSIG_PLUGIN_ID].contains(&plugin_id) {
        return Err(Failure::Unsupported(format!(
            "No '{plugin_id}' accounts here"
        )));
    }
    let mut config = restorable.config(name, restorable.network.unwrap_or(network));
    fill_endpoints(&mut config)?;
    if plugin_id == SP_PLUGIN_ID {
        config.to_sp_config().map_err(Failure::InvalidDescriptor)?;
    }
    let created = crate::config::persist_creation(config.clone());
    if !created.is_ok {
        return Err(if created.error == "already_exists" {
            Failure::Exists(format!(
                "An account named '{}' exists: delete it first",
                config.account_name
            ))
        } else {
            Failure::Other(created.error)
        });
    }
    let refused_psbts = match apply_state(&config, &restorable.state) {
        Ok(refused) => refused,
        Err(error) => {
            // Nothing partial stays: the account created goes.
            if let Err(removal) =
                crate::account_storage::delete_owned(plugin_id, &config.account_name)
            {
                log::error!("restore: removing the partial account failed: {removal}");
            }
            return Err(Failure::Other(error));
        }
    };
    restore_keys(&config, &restorable.key_names, &restorable.key_states);
    Ok((
        config.account_name.clone(),
        restorable.unread_psbts + refused_psbts,
    ))
}

/// Restores the `plugin_id` account the backup `bytes` holds, an encrypted one opened
/// with `keys` or `mnemonic`, as the new account `name`: refused when one exists. On
/// `network` when the backup does not tell its own.
pub fn restore_account_backup(
    plugin_id: &str,
    bytes: &[u8],
    keys: Vec<String>,
    mnemonic: String,
    name: String,
    network: Network,
) -> BackupRestore {
    let mnemonic = Zeroizing::new(mnemonic);
    match restore(plugin_id, bytes, &keys, &mnemonic, name, network) {
        Ok((account, psbts_left)) => BackupRestore {
            is_ok: true,
            error: String::new(),
            failure: BackupFailure::None,
            account,
            psbts_left,
        },
        Err(failure) => BackupRestore {
            is_ok: false,
            error: failure.message(),
            failure: failure.kind(),
            account: String::new(),
            psbts_left: 0,
        },
    }
}
