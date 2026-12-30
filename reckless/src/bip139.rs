//! BIP139 wallet exports: the fields Reckless writes and reads.
//!
//! A reader ignores the fields it does not know (BIP139, Backwards Compatibility): only
//! what Reckless uses is modelled here, and what it cannot restore, to warn about it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

const VERSION_PREFIX: &str = "BIP139-";
/// The version of the format Reckless reads and writes. A later one is not backward
/// compatible.
const VERSION: u32 = 1;

/// The `type` of an account holding a BIP380 output descriptor.
pub const TYPE_BIP380: &str = "bip380";
/// The `type` of an account holding a BIP392 silent payment descriptor.
pub const TYPE_BIP392: &str = "bip392";

/// A BIP139 wallet export: a wallet and its accounts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WalletBackup {
    /// `BIP139-<version>`.
    pub version: String,
    /// `bitcoin`, `testnet3`, `testnet4`, `signet`, `mutinynet` or `regtest`.
    pub network: String,
    pub accounts: Vec<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The name and version of the software that wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exporter: Option<String>,
    /// The transactions by txid.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub transactions: Value,
    /// The PSBTs by the txid of their unsigned transaction.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub psbts: Value,
    /// The signers and their devices.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub signers: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proprietary: Option<Value>,
}

/// One account of a wallet export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    /// `bip380`, `multi_bip380`, `bip388` or `bip392`.
    #[serde(rename = "type")]
    pub kind: String,
    /// A string, or what `kind` defines.
    pub descriptor: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_index: Option<u32>,
    /// The account's creation time, as a block height at or before the true one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_block: Option<u32>,
    /// The height the account was synced to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_height: Option<u32>,
    /// The BIP329 labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<Label>>,
    /// How the account uses each key, by fingerprint: Reckless keeps their aliases.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub keys: Value,
    /// The txids of its transactions and PSBTs. A restore reads them from the wallet's own.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub transactions: Value,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub psbts: Value,
}

/// A BIP329 label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    /// `tx`, `addr`, `pubkey`, `input`, `output` or `xpub`.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Whether an array or an object holds an entry.
fn holds_entries(value: &Value) -> bool {
    match value {
        Value::Array(entries) => !entries.is_empty(),
        Value::Object(entries) => !entries.is_empty(),
        _ => false,
    }
}

impl WalletBackup {
    pub fn new(network: String, accounts: Vec<Account>) -> Self {
        Self {
            version: format!("{VERSION_PREFIX}{VERSION}"),
            network,
            accounts,
            name: None,
            exporter: None,
            transactions: Value::Null,
            psbts: Value::Null,
            signers: Value::Null,
            proprietary: None,
        }
    }

    /// The document `bytes` holds, refused without its mandatory fields, without an account
    /// or of another version, as BIP139 requires.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let backup: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let version = backup
            .version
            .strip_prefix(VERSION_PREFIX)
            .and_then(|version| version.parse::<u32>().ok());
        if version != Some(VERSION) {
            return Err(format!(
                "a wallet backup of version '{}', only {VERSION_PREFIX}{VERSION} is read",
                backup.version
            ));
        }
        if backup.accounts.is_empty() {
            return Err("a BIP139 wallet backup holds at least one account".into());
        }
        Ok(backup)
    }

    /// Whether a key of an account carries a proof that a device registered a descriptor.
    pub fn has_registrations(&self) -> bool {
        self.accounts
            .iter()
            .filter_map(|account| account.keys.as_object())
            .flat_map(|keys| keys.values())
            .any(|key| holds_entries(&key["proof_of_registration"]))
    }

    pub fn has_psbts(&self) -> bool {
        holds_entries(&self.psbts)
    }
}

impl Account {
    pub fn new(kind: &str, descriptor: &str) -> Self {
        Self {
            kind: kind.into(),
            descriptor: Value::String(descriptor.into()),
            name: None,
            receive_index: None,
            change_index: None,
            birth_block: None,
            last_height: None,
            labels: None,
            keys: Value::Null,
            transactions: Value::Null,
            psbts: Value::Null,
        }
    }

    /// The aliases of its keys, by fingerprint.
    pub fn key_aliases(&self) -> impl Iterator<Item = (&str, &str)> {
        self.keys
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(fingerprint, key)| Some((fingerprint.as_str(), key["alias"].as_str()?)))
    }

    /// The descriptor as text, refused for an account of a type Reckless has not.
    pub fn descriptor_text(&self) -> Result<&str, String> {
        if ![TYPE_BIP380, TYPE_BIP392].contains(&self.kind.as_str()) {
            return Err(format!(
                "This backup holds an account of type '{}', which Reckless does not restore",
                self.kind
            ));
        }
        self.descriptor
            .as_str()
            .ok_or_else(|| "An account descriptor of the backup is not a text".into())
    }
}
