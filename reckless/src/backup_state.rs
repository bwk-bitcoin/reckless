//! What an account's backup holds beside its descriptors, indexes, labels and settings: its
//! transactions, its saved PSBTs, and its keys' devices and registrations, in and out of
//! their BIP139 form (`crate::bip139`).
//!
//! BIP139 has no place for all of what Reckless keeps of a key or a saved PSBT: that is
//! written whole in the document's `proprietary` object too, and read from there first.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::{
    consensus::encode::{deserialize_hex, serialize_hex},
    OutPoint, Transaction, Txid,
};
use bwk::bwk_electrum::{scanner::ElectrumScanner, tx_store::TxEntry};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{
    bip139::WalletBackup,
    ffi::SavedPsbtRecord,
    hwi::wallet_name,
    keys::{record::QR_MODULE, DescriptorEntry, DeviceRecord, KeyRecord},
    musig::decode_psbt,
    psbt_transfer::decode_psbt_text,
    saved_psbt::restarted,
};

/// The `module` of a device seen over USB.
const HWI_MODULE: &str = "hwi";
/// The BIP139 device transports of the modules above.
const TRANSPORT_USB: &str = "usb";
const TRANSPORT_QR: &str = "qr";

/// A transaction of the account, with its block's height and time when it has one.
#[derive(Debug, Clone)]
pub(crate) struct AccountTx {
    pub(crate) tx: Transaction,
    pub(crate) height: Option<u32>,
    pub(crate) time: Option<u64>,
}

/// What Keys holds of a key for one account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeyState {
    #[serde(default)]
    pub(crate) devices: Vec<DeviceRecord>,
    /// The account's descriptors a device registered.
    #[serde(default)]
    pub(crate) registrations: Vec<DescriptorEntry>,
}

/// A PSBT a backup holds.
#[derive(Debug, Clone)]
pub(crate) enum BackupPsbt {
    /// One Reckless saved.
    Saved(Box<SavedPsbtRecord>),
    /// Another wallet's, as a binary PSBT.
    Foreign(Vec<u8>),
}

// ===== Transactions =====

pub(crate) fn scanner_transactions(scanner: &ElectrumScanner) -> Vec<AccountTx> {
    scanner
        .tx_history()
        .iter()
        .map(|entry| AccountTx {
            tx: entry.tx().clone(),
            height: entry.height().and_then(|height| u32::try_from(height).ok()),
            time: entry.timestamp(),
        })
        .collect()
}

/// The `transactions` of a document, by txid.
pub(crate) fn transactions_object(transactions: &[AccountTx]) -> Map<String, Value> {
    let mut object = Map::new();
    for entry in transactions {
        let txid = entry.tx.compute_txid().to_string();
        // Two sub-accounts may hold it, one of them not told of its block yet.
        if entry.height.is_none() && object.contains_key(&txid) {
            continue;
        }
        let mut fields = Map::new();
        fields.insert("hex".into(), serialize_hex(&entry.tx).into());
        if let Some(height) = entry.height {
            fields.insert("blockheight".into(), height.into());
            if let Some(time) = entry.time {
                fields.insert("block_time".into(), time.into());
            }
        }
        object.insert(txid, fields.into());
    }
    object
}

/// The transactions of `document` a block holds. An unconfirmed one may have been replaced
/// since: restored, it would mark its inputs spent for good, so only a scan brings it back.
pub(crate) fn confirmed_transactions(document: &WalletBackup) -> Vec<Transaction> {
    let Some(entries) = document.transactions.as_object() else {
        return vec![];
    };
    entries
        .iter()
        .filter(|(_, entry)| entry["blockheight"].is_u64())
        .filter_map(|(txid, entry)| {
            let tx: Transaction = deserialize_hex(entry["hex"].as_str()?).ok()?;
            (tx.compute_txid().to_string() == *txid).then_some(tx)
        })
        .collect()
}

/// Puts in `scanner` those of `transactions` that pay it or spend its coins. They read as
/// unconfirmed until its server reports and proves them.
pub(crate) fn restore_transactions(
    scanner: &ElectrumScanner,
    transactions: &[Transaction],
) -> Result<(), String> {
    let mut coins = scanner.coin_store().lock().map_err(|e| e.to_string())?;
    let mut owned = BTreeSet::new();
    {
        let addresses = coins.address_store();
        let addresses = addresses.lock().map_err(|e| e.to_string())?;
        for tx in transactions {
            let txid = tx.compute_txid();
            for (vout, output) in (0u32..).zip(&tx.output) {
                if addresses.contains_spk(&output.script_pubkey) {
                    owned.insert(OutPoint { txid, vout });
                }
            }
        }
    }
    let funded: BTreeSet<Txid> = owned.iter().map(|outpoint| outpoint.txid).collect();
    let store = coins.tx_store_mut();
    for tx in transactions {
        let txid = tx.compute_txid();
        let spends = tx
            .input
            .iter()
            .any(|input| owned.contains(&input.previous_output));
        if (spends || funded.contains(&txid)) && store.get(&txid).is_none() {
            store.update(TxEntry::unconfirmed(tx.clone()));
        }
    }
    // The coin view follows the new transactions.
    coins.generate();
    coins
        .tx_store_mut()
        .try_persist()
        .map_err(|e| e.to_string())
}

// ===== Keys =====

impl KeyState {
    /// What `record` holds for the account of `descriptors`.
    pub(crate) fn of(record: &KeyRecord, descriptors: &[&str]) -> Self {
        Self {
            devices: record.devices.clone(),
            registrations: record
                .descriptors
                .iter()
                .filter(|entry| {
                    descriptors.contains(&entry.descriptor.as_str())
                        && (entry.hmac.is_some() || entry.stored || entry.proof.is_some())
                })
                .cloned()
                .collect(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.registrations.is_empty()
    }
}

/// The BIP139 signer of the key `fingerprint`. Its registrations are left out: a proof only
/// holds for the wallet name it was registered under, which BIP139 does not record.
pub(crate) fn signer_object(fingerprint: &str, devices: &[DeviceRecord]) -> Value {
    let devices: Vec<Value> = devices
        .iter()
        .map(|device| {
            let mut fields = Map::new();
            for (name, text) in [
                ("vendor", &device.kind),
                ("model", &device.model),
                ("firmware_version", &device.version),
            ] {
                if !text.is_empty() {
                    fields.insert(name.into(), text.as_str().into());
                }
            }
            let transport = match device.module.as_str() {
                HWI_MODULE => Some(TRANSPORT_USB),
                QR_MODULE => Some(TRANSPORT_QR),
                _ => None,
            };
            if let Some(transport) = transport {
                fields.insert("transports".into(), json!([transport]));
            }
            if device.module == QR_MODULE && device.capabilities != 0 {
                fields.insert("bip377_capabilities".into(), json!([device.capabilities]));
            }
            fields.into()
        })
        .collect();
    json!({ "fingerprints": [fingerprint], "devices": devices })
}

/// The device a BIP139 signer lists, None when it is reached over no transport Reckless has.
fn device_of(device: &Value) -> Option<DeviceRecord> {
    let transports = device["transports"].as_array()?;
    let module = transports
        .iter()
        .find_map(|transport| match transport.as_str()? {
            TRANSPORT_USB => Some(HWI_MODULE),
            TRANSPORT_QR => Some(QR_MODULE),
            _ => None,
        })?;
    let text = |name: &str| device[name].as_str().unwrap_or_default().to_string();
    let vendor = text("vendor");
    if vendor.is_empty() {
        return None;
    }
    Some(DeviceRecord {
        kind: vendor,
        model: text("model"),
        serial: String::new(),
        module: module.into(),
        version: text("firmware_version"),
        capabilities: device["bip377_capabilities"][0]
            .as_u64()
            .and_then(|bits| u32::try_from(bits).ok())
            .map_or(0, crate::keys::qr_capabilities),
    })
}

/// What `document` holds of its keys, by fingerprint: from `own`, what Reckless wrote of
/// them, else from the signers BIP139 lists.
pub(crate) fn key_states(
    document: &WalletBackup,
    own: Option<&Value>,
) -> BTreeMap<String, KeyState> {
    if let Some(own) = own.and_then(Value::as_object) {
        return own
            .iter()
            .filter_map(|(fingerprint, state)| {
                let mut state: KeyState = serde_json::from_value(state.clone()).ok()?;
                // A proof is of the name the wallet was registered under.
                state
                    .registrations
                    .retain(|entry| entry.alias == wallet_name(&entry.descriptor));
                Some((fingerprint.to_lowercase(), state))
            })
            .collect();
    }
    let mut states: BTreeMap<String, KeyState> = BTreeMap::new();
    for signer in document.signers.as_array().into_iter().flatten() {
        let devices: Vec<DeviceRecord> = signer["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(device_of)
            .collect();
        for fingerprint in signer["fingerprints"].as_array().into_iter().flatten() {
            if let Some(fingerprint) = fingerprint.as_str() {
                states
                    .entry(fingerprint.to_lowercase())
                    .or_default()
                    .devices
                    .extend(devices.iter().cloned());
            }
        }
    }
    states
}

// ===== PSBTs =====

/// `records` as a backup holds them: their unfinished MuSig2 rounds started over.
pub(crate) fn saved_for_backup(records: &[SavedPsbtRecord]) -> Vec<SavedPsbtRecord> {
    records
        .iter()
        .filter_map(|record| match restarted(record) {
            Ok(record) => Some(record),
            Err(e) => {
                log::warn!("backup: the saved PSBT {} is left out: {e}", record.id);
                None
            }
        })
        .collect()
}

/// The `psbts` of a document, by the txid of their unsigned transaction.
pub(crate) fn psbts_object(records: &[SavedPsbtRecord]) -> Result<Map<String, Value>, String> {
    records
        .iter()
        .map(|record| {
            let psbt = decode_psbt(&record.current_psbt_v2_hex)?;
            Ok((
                psbt.unsigned_tx.compute_txid().to_string(),
                STANDARD.encode(psbt.serialize()).into(),
            ))
        })
        .collect()
}

/// The PSBTs of `document`, and how many cannot be read: from `own`, the records Reckless
/// wrote, else from the PSBTs BIP139 lists. A restore starts their MuSig2 rounds over: the
/// nonces of a round belong to the signers' sessions, which no backup holds.
pub(crate) fn backup_psbts(document: &WalletBackup, own: Option<&Value>) -> (Vec<BackupPsbt>, u32) {
    let read: Vec<Result<BackupPsbt, String>> = match own.and_then(Value::as_array) {
        Some(own) => own
            .iter()
            .map(|record| {
                let record: SavedPsbtRecord =
                    serde_json::from_value(record.clone()).map_err(|e| e.to_string())?;
                Ok(BackupPsbt::Saved(Box::new(restarted(&record)?)))
            })
            .collect(),
        None => document
            .psbts
            .as_object()
            .into_iter()
            .flat_map(Map::values)
            .map(|psbt| {
                let text = psbt.as_str().ok_or("not a text")?;
                let mut psbt = decode_psbt_text(text.as_bytes())?
                    .into_bitcoin_psbt()
                    .map_err(|e| format!("{e:?}"))?;
                crate::keys::musig_sessions::start_over(&mut [&mut psbt])?;
                Ok(BackupPsbt::Foreign(psbt.serialize()))
            })
            .collect(),
    };
    let mut psbts = vec![];
    let mut unread = 0;
    for psbt in read {
        match psbt {
            Ok(psbt) => psbts.push(psbt),
            Err(e) => {
                log::warn!("backup: a PSBT cannot be read: {e}");
                unread += 1;
            }
        }
    }
    (psbts, unread)
}

impl BackupPsbt {
    /// Whether it is still to sign with MuSig2: its signers start over.
    pub(crate) fn restarts_musig(&self) -> bool {
        let psbt = match self {
            Self::Saved(record) if !record.finalized_tx_hex.is_empty() => return false,
            Self::Saved(record) => decode_psbt(&record.current_psbt_v2_hex),
            Self::Foreign(bytes) => bitcoin::Psbt::deserialize(bytes).map_err(|e| e.to_string()),
        };
        psbt.is_ok_and(|psbt| crate::keys::musig_sessions::is_musig(&psbt))
    }
}
