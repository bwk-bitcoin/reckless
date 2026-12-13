//! The account's bwk stores held in RAM, each one a file of the plugin's storage: the
//! files are handed in when the account opens, and the C++ side takes the changed ones
//! to write them through the host's IStorage.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use bwk::{
    bwk_electrum::persistence::{BackendFactory, BackendIdentity, BackendKind},
    persist::{backend::PersistenceBackend, PersistError},
};

use crate::ffi::StoreFile;

type Rows = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Default)]
struct Files {
    /// By file name: `<kind>.<store>.json`.
    rows: BTreeMap<String, Rows>,
    dirty: BTreeSet<String>,
}

/// Every store of one account, shared by the backends bwk opens for it.
#[derive(Debug, Clone, Default)]
pub struct AccountFiles(Arc<Mutex<Files>>);

impl AccountFiles {
    /// The stores of `files`, as `take_dirty()` wrote them.
    pub fn load(files: &[StoreFile]) -> Result<Self, String> {
        let mut rows = BTreeMap::new();
        for file in files {
            rows.insert(file.name.clone(), decode(&file.data)?);
        }
        Ok(Self(Arc::new(Mutex::new(Files {
            rows,
            dirty: BTreeSet::new(),
        }))))
    }

    /// The files changed since the last call, to write.
    pub fn take_dirty(&self) -> Vec<StoreFile> {
        let Ok(mut files) = self.0.lock() else {
            log::error!("AccountFiles::take_dirty: poisoned");
            return Vec::new();
        };
        let dirty = std::mem::take(&mut files.dirty);
        dirty
            .into_iter()
            .map(|name| StoreFile {
                data: encode(files.rows.get(&name).unwrap_or(&Rows::new())),
                name,
            })
            .collect()
    }
}

impl BackendFactory for AccountFiles {
    fn open(
        &self,
        identity: &BackendIdentity,
    ) -> Result<Arc<dyn PersistenceBackend>, PersistError> {
        let kind = match identity.kind {
            BackendKind::Wallet => "wallet".to_string(),
            BackendKind::Headers => "headers".to_string(),
            BackendKind::SilentPayment => "sp".to_string(),
            BackendKind::SubAccount(index) => format!("sub{index}"),
        };
        Ok(Arc::new(KindBackend {
            files: self.clone(),
            kind,
        }))
    }
}

/// The stores of one backend kind of the account.
#[derive(Debug)]
struct KindBackend {
    files: AccountFiles,
    kind: String,
}

impl KindBackend {
    fn file(&self, store: &str) -> String {
        format!("{}.{store}.json", self.kind)
    }

    fn with<T>(&self, f: impl FnOnce(&mut Files) -> T) -> Result<T, PersistError> {
        let mut files = self
            .files
            .0
            .lock()
            .map_err(|e| PersistError::Io(e.to_string()))?;
        Ok(f(&mut files))
    }
}

impl PersistenceBackend for KindBackend {
    fn get_row(&self, store: &str, key: &str) -> Result<Option<Vec<u8>>, PersistError> {
        self.validate_store_name(store)?;
        let file = self.file(store);
        self.with(|files| {
            files
                .rows
                .get(&file)
                .and_then(|rows| rows.get(key))
                .cloned()
        })
    }

    fn get_rows(&self, store: &str) -> Result<Vec<(String, Vec<u8>)>, PersistError> {
        self.validate_store_name(store)?;
        let file = self.file(store);
        self.with(|files| {
            files
                .rows
                .get(&file)
                .map(|rows| rows.clone().into_iter().collect())
                .unwrap_or_default()
        })
    }

    fn put_row(&self, store: &str, key: &str, bytes: &[u8]) -> Result<(), PersistError> {
        self.flush_batch(store, &[(key.to_string(), bytes.to_vec())], &[])
    }

    fn delete_row(&self, store: &str, key: &str) -> Result<(), PersistError> {
        self.flush_batch(store, &[], &[key.to_string()])
    }

    fn flush_batch(
        &self,
        store: &str,
        inserts: &[(String, Vec<u8>)],
        removed: &[String],
    ) -> Result<(), PersistError> {
        self.validate_store_name(store)?;
        let file = self.file(store);
        self.with(|files| {
            let rows = files.rows.entry(file.clone()).or_default();
            for key in removed {
                rows.remove(key);
            }
            for (key, bytes) in inserts {
                rows.insert(key.clone(), bytes.clone());
            }
            files.dirty.insert(file);
        })
    }
}

/// A store as JSON: its keys, each with its row in hex.
fn encode(rows: &Rows) -> Vec<u8> {
    let object: serde_json::Map<String, serde_json::Value> = rows
        .iter()
        .map(|(key, bytes)| (key.clone(), hex::encode(bytes).into()))
        .collect();
    serde_json::Value::Object(object).to_string().into_bytes()
}

fn decode(data: &[u8]) -> Result<Rows, String> {
    let value: serde_json::Value =
        serde_json::from_slice(data).map_err(|e| format!("unreadable store file: {e}"))?;
    let object = value.as_object().ok_or("a store file is not an object")?;
    object
        .iter()
        .map(|(key, row)| {
            let row = row.as_str().ok_or("a store row is not a string")?;
            hex::decode(row)
                .map(|bytes| (key.clone(), bytes))
                .map_err(|e| format!("a store row is not hex: {e}"))
        })
        .collect()
}
