//! External plugins, kept in the app state like everything else (ws-plaude/silent#41).
//!
//! A plugin enters only through `install`, from the bundle the user dropped in the
//! app, whatever its file name (ws-plaude/silent#69), or downloaded from the store. The
//! bundle is a ZIP holding a root `manifest.json`, one library under `payload/` and the
//! translation catalogs under `i18n/` the manifest declares, nothing else. A plugin that
//! only translates the app has no library. It is read in memory, its library admitted without running
//! it and its app catalogs checked, then sealed into one installed bundle,
//! `plugins/<opaque>.bip138`. Nothing else under `~/.reckless/plugins/` is ever read, so
//! a library swapped on disk is not loaded: the host loads the bytes `library`
//! opens, the ones it hashes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use base64::prelude::BASE64_STANDARD;
use base64::Engine;
use reckless_plugin_format::{
    admission::Compatibility,
    bundle::{read_file, Contents},
    manifest::{valid_name, Access, CATALOG_PREFIX, CATALOG_SUFFIX},
    sha256,
    signature::Signatures,
    Hash, XOnlyPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::{
    app_state::{self, RemovalPhase},
    config::datadir,
    ffi::{
        AppCatalogEntry, PluginAdmission, PluginAppCatalog, PluginCatalog, PluginDescription,
        PluginGrantedAccess, PluginHost, PluginInstallResult, PluginLibraryResult, PluginMetadata,
        PluginMetadataField, PluginMetadataKind, PluginStop, PluginTrust,
    },
    lang_catalog,
    plugin_store::{Build, Signers, Store},
    state_crypt::{self, SEALED_EXTENSION},
};

/// Where the sealed bundles live.
pub const PLUGINS_DIR: &str = "plugins";
/// The sealed bundle's own format. One of another version is not read: the plugin is
/// imported again.
const BUNDLE_VERSION: u32 = 4;

/// The entry of a plugin's own catalogs translating the manifest's description.
const DESCRIPTION_ID: &str = "plugin-description";

/// The build of each plugin opened last, by plugin id, its files left out: the one that may
/// still run once an update is installed.
static OPENED: Mutex<BTreeMap<String, Bundle>> = Mutex::new(BTreeMap::new());

/// One installed plugin, as sealed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Bundle {
    version: u32,
    /// The manifest, as the plugin ships it: its `id`, `name`, `version`...
    sidecar: serde_json::Map<String, serde_json::Value>,
    /// The library's file name, for its type (`.so`, `.dylib`, `.dll`). Empty, as the
    /// library, for a plugin that only translates the app.
    library_name: String,
    /// The library, base64.
    library: String,
    /// Translation catalogs by file name (`reckless_en.lang`).
    catalogs: BTreeMap<String, String>,
    app_catalogs: Vec<AppCatalog>,
    /// Identifies the build, whoever signed it.
    digest: sha256::Hash,
    /// Checked when the bundle was installed. Nothing for an unsigned one.
    signatures: Option<Signatures>,
    /// Downloaded from the store, and not dropped in by hand.
    from_store: bool,
    /// What the plugin may ask the user for.
    access: BTreeSet<Access>,
    /// What the version the user answered last may ask, when they are asked again for it
    /// declares something else.
    answered_access: Option<BTreeSet<Access>>,
}

/// A translation of the app itself, as the plugin ships it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppCatalog {
    pub locale: String,
    /// The language's own name.
    pub autonym: String,
    pub text: String,
}

/// An installed plugin's library and catalogs, opened. No library for a plugin that
/// only translates the app.
#[derive(Debug, Clone)]
pub struct Opened {
    pub library_name: String,
    pub library: Vec<u8>,
    pub catalogs: Vec<(String, String)>,
    pub app_catalogs: Vec<AppCatalog>,
    pub access: BTreeSet<Access>,
    pub answered_access: Option<BTreeSet<Access>>,
}

fn bundle_path(id: &str) -> Result<PathBuf, String> {
    Ok(datadir().join(PLUGINS_DIR).join(format!(
        "{}.{SEALED_EXTENSION}",
        state_crypt::opaque_name("plugin-bundle", id)?
    )))
}

fn sidecar_id(sidecar: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    sidecar
        .get("id")
        .and_then(|id| id.as_str())
        .map(|id| id.trim().to_string())
}

/// Checks what only this app can, its texts an app catalog translates, and makes the
/// bundle to seal.
fn sealed(contents: Contents, from_store: bool) -> Result<Bundle, String> {
    let sidecar = match serde_json::to_value(&contents.manifest).map_err(|e| e.to_string())? {
        serde_json::Value::Object(sidecar) => sidecar,
        _ => return Err("manifest is not a JSON object".into()),
    };
    let mut app_catalogs = Vec::new();
    for (translation, text) in contents
        .manifest
        .app_translations
        .into_iter()
        .zip(contents.app_catalogs)
    {
        lang_catalog::check_app_catalog(&text)
            .map_err(|e| format!("'{}': {e}", translation.path()))?;
        app_catalogs.push(AppCatalog {
            locale: translation.locale,
            autonym: translation.autonym,
            text,
        });
    }
    Ok(Bundle {
        version: BUNDLE_VERSION,
        sidecar,
        library_name: contents.library_name,
        library: BASE64_STANDARD.encode(contents.library),
        catalogs: contents.catalogs.into_iter().collect(),
        app_catalogs,
        digest: contents.digest,
        signatures: contents.signatures,
        from_store,
        access: contents.manifest.access.into_iter().collect(),
        answered_access: None,
    })
}

impl Bundle {
    /// The library's sha256, hex, which the access answers are kept by.
    fn library_hash(&self) -> Result<String, String> {
        let library = BASE64_STANDARD
            .decode(self.library.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(sha256::Hash::hash(&library).to_string())
    }

    fn author(&self) -> Option<XOnlyPublicKey> {
        self.signatures
            .as_ref()
            .map(|signatures| signatures.author.key)
    }

    fn text(&self, field: &str) -> &str {
        self.sidecar
            .get(field)
            .and_then(|value| value.as_str())
            .unwrap_or_default()
    }

    fn without_files(&self) -> Self {
        Self {
            version: self.version,
            sidecar: self.sidecar.clone(),
            library_name: self.library_name.clone(),
            library: String::new(),
            catalogs: BTreeMap::new(),
            app_catalogs: Vec::new(),
            digest: self.digest,
            signatures: self.signatures.clone(),
            from_store: self.from_store,
            access: self.access.clone(),
            answered_access: None,
        }
    }

    pub(crate) fn build(&self) -> Build<'_> {
        Build {
            id: self.text("id"),
            version: self.text("version"),
            digest: self.digest,
            signers: Signers::of(self.signatures.as_ref()),
        }
    }
}

/// Keeps in `bundle` what the user last answered for, to show what changes, when it
/// replaces `installed`. Answers the library whose answers it takes: the one replaced, when
/// its author and its access are the same.
fn replace_access(bundle: &mut Bundle, installed: &Bundle) -> Result<Option<String>, String> {
    let hash = installed.library_hash()?;
    let answered = app_state::has_plugin_answers(&hash);
    let previous = if answered {
        Some(&installed.access)
    } else {
        installed.answered_access.as_ref()
    };
    bundle.answered_access = previous.filter(|access| **access != bundle.access).cloned();
    let same = bundle.access == installed.access
        && bundle.author().is_some()
        && bundle.author() == installed.author();
    Ok((answered && same).then_some(hash))
}

/// Seals the plugin `contents` into the state, replacing an earlier version of the same id,
/// when its signatures allow it. One that needs the user's word is sealed once `confirmed`
/// is its digest. Nothing is written otherwise, or when a check fails.
pub fn install(
    contents: Contents,
    from_store: bool,
    confirmed: &str,
) -> Result<PluginInstallResult, String> {
    let id = contents.manifest.id.clone();
    let hash = sha256::Hash::hash(&contents.library).to_string();
    let (result, answered) = publish(sealed(contents, from_store)?, confirmed)?;
    if let Some(answered) = answered {
        // Without them the user is only asked again.
        if let Err(error) = app_state::keep_plugin_answers(&id, &answered, &hash) {
            log::error!("the access answers of plugin '{id}' were not kept: {error}");
        }
    }
    Ok(result)
}

/// The bundle at `path`, its library admitted for `host`.
fn read_dropped(path: &Path, host: &Compatibility) -> Result<Contents, String> {
    Contents::read(&read_file(path)?, Some(host)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Seals `bundle` if it may be. Answers the library whose access answers it takes too.
fn publish(
    mut bundle: Bundle,
    confirmed: &str,
) -> Result<(PluginInstallResult, Option<String>), String> {
    let _publication = state_crypt::publication_guard();
    let _state = crate::storage::app_state_lock(&datadir())?;
    let id = bundle.text("id").to_string();
    if crate::app_state::plugin_removal_pending(&id)? {
        return Err("plugin removal must be completed before reinstalling".into());
    }
    let path = bundle_path(&id)?;
    let installed = if path.exists() {
        // One that cannot be read is replaced all the same, as a new plugin.
        read_bundle(&path)
            .inspect_err(|error| log::error!("plugin bundle: {error}"))
            .ok()
    } else {
        None
    };

    let store = Store::load()?;
    let build = bundle.build();
    let admission = store.admit(
        &build,
        installed.as_ref().map(Bundle::build).as_ref(),
        bundle.from_store,
    );
    let mut result = PluginInstallResult {
        is_ok: false,
        name: bundle.text("name").to_string(),
        version: build.version.to_string(),
        digest: build.digest.to_string(),
        trust: store.trust(&build.signers),
        stop: store.stop(&build),
        plugin_id: id,
        admission,
        error: String::new(),
    };
    match admission {
        PluginAdmission::Install => {}
        PluginAdmission::Confirm if confirmed == result.digest => store.accept(&build)?,
        _ => return Ok((result, None)),
    }

    let answered = match installed.map(|installed| replace_access(&mut bundle, &installed)) {
        Some(Ok(hash)) => hash,
        Some(Err(error)) => {
            log::error!("plugin bundle: {error}");
            None
        }
        None => None,
    };
    let text = serde_json::to_string(&bundle).map_err(|e| e.to_string())?;
    fs::create_dir_all(datadir().join(PLUGINS_DIR)).map_err(|error| error.to_string())?;
    state_crypt::write_state_durable(&path, &text)?;
    result.is_ok = true;
    Ok((result, answered))
}

/// Lets the installed plugin `id` run in spite of the alert that stopped it.
fn accept_stop(id: &str) -> Result<(), String> {
    let _publication = state_crypt::publication_guard();
    let _state = crate::storage::app_state_lock(&datadir())?;
    let bundle = read_bundle(&bundle_path(id)?)?;
    Store::load()?.accept(&bundle.build())
}

fn read_bundle(path: &Path) -> Result<Bundle, String> {
    let text =
        state_crypt::read_state(path)?.ok_or_else(|| format!("{} is gone", path.display()))?;
    let bundle: Bundle =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if bundle.version != BUNDLE_VERSION {
        return Err(format!(
            "{} was written by another version of Reckless",
            path.display()
        ));
    }
    Ok(bundle)
}

/// Every installed plugin's sidecar, as JSON text. A bundle that does not open is
/// skipped.
pub fn list() -> Vec<String> {
    let mut sidecars: Vec<_> = installed()
        .into_iter()
        .map(|bundle| serde_json::Value::Object(bundle.sidecar).to_string())
        .collect();
    sidecars.sort();
    sidecars
}

/// Every installed bundle that opens and matches its id, without its library.
pub(crate) fn installed() -> Vec<Bundle> {
    let dir = datadir().join(PLUGINS_DIR);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut bundles = Vec::new();
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.extension().and_then(|e| e.to_str()) != Some(SEALED_EXTENSION) {
            continue;
        }
        match read_bundle(&path) {
            Ok(mut bundle) => {
                bundle.library.clear();
                bundle.library.shrink_to_fit();
                // A bundle under another id's name is not that plugin.
                let id = sidecar_id(&bundle.sidecar).unwrap_or_default();
                if bundle_path(&id).ok().as_deref() != Some(path.as_path()) {
                    log::error!("plugin bundle {} does not match its id", path.display());
                    continue;
                }
                bundles.push(bundle);
            }
            Err(e) => log::error!("plugin bundle: {e}"),
        }
    }
    bundles
}

/// The descriptions the plugin's own catalogs give, plain text only.
fn descriptions(catalogs: &BTreeMap<String, String>) -> Vec<PluginDescription> {
    let mut descriptions = Vec::new();
    for (name, text) in catalogs {
        let locale = name
            .strip_prefix(CATALOG_PREFIX)
            .and_then(|name| name.strip_suffix(CATALOG_SUFFIX));
        let Some(locale) = locale else {
            continue;
        };
        let description = lang_catalog::parse(text).and_then(|mut messages| {
            match messages.remove(DESCRIPTION_ID) {
                Some(text) => lang_catalog::check_plain(&text).map(|()| Some(text)),
                None => Ok(None),
            }
        });
        match description {
            Ok(Some(text)) => descriptions.push(PluginDescription {
                locale: locale.to_string(),
                text,
            }),
            Ok(None) => {}
            Err(e) => log::error!("plugin description in {name}: {e}"),
        }
    }
    descriptions
}

pub fn plugin_metadata(host: PluginHost) -> Vec<PluginMetadata> {
    let host = host.into();
    let store = match Store::load() {
        Ok(store) => store,
        Err(error) => {
            log::error!("plugin store: {error}");
            return Vec::new();
        }
    };
    let opened = OPENED.lock().unwrap_or_else(|e| e.into_inner());
    let mut result = Vec::new();
    for bundle in installed() {
        let Some(id) = sidecar_id(&bundle.sidecar) else {
            continue;
        };
        let mark = store.mark(
            &bundle.build(),
            opened.get(&id).map(Bundle::build).as_ref(),
            bundle.from_store,
            &host,
        );
        let mut fields = Vec::new();
        for (key, value) in bundle.sidecar {
            if key == "id" {
                continue;
            }
            let mut field = PluginMetadataField {
                key,
                ..Default::default()
            };
            match value {
                serde_json::Value::String(value) => {
                    field.kind = PluginMetadataKind::Text;
                    field.text = value;
                }
                serde_json::Value::Number(value) => {
                    let Some(number) = value.as_f64() else {
                        continue;
                    };
                    field.kind = PluginMetadataKind::Number;
                    field.number = number;
                }
                serde_json::Value::Bool(value) => {
                    field.kind = PluginMetadataKind::Flag;
                    field.flag = value;
                }
                serde_json::Value::Array(values) => {
                    field.kind = PluginMetadataKind::Strings;
                    field.items = values
                        .into_iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                }
                _ => continue,
            }
            fields.push(field);
        }
        result.push(PluginMetadata {
            id,
            fields,
            mark,
            descriptions: descriptions(&bundle.catalogs),
        });
    }
    result.sort_by(|a, b| a.id.cmp(&b.id));
    result
}

/// The library and catalogs of the plugin `id`, unless an alert stops it.
pub fn open(id: &str) -> Result<Opened, String> {
    if !valid_name(id) {
        return Err(format!("invalid plugin id '{id}'"));
    }
    let bundle = read_bundle(&bundle_path(id)?)?;
    Store::load()?.check_runs(&bundle.build())?;
    OPENED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.to_string(), bundle.without_files());
    let library = BASE64_STANDARD
        .decode(bundle.library.as_bytes())
        .map_err(|e| format!("plugin '{id}': {e}"))?;
    Ok(Opened {
        library_name: bundle.library_name,
        library,
        catalogs: bundle.catalogs.into_iter().collect(),
        app_catalogs: bundle.app_catalogs,
        access: bundle.access,
        answered_access: bundle.answered_access,
    })
}

pub(crate) fn granted(access: &BTreeSet<Access>) -> PluginGrantedAccess {
    PluginGrantedAccess {
        account: access.contains(&Access::Accounts),
        labels: access.contains(&Access::Labels),
        psbts: access.contains(&Access::Psbts),
        keys: access.contains(&Access::Keys),
        state: access.contains(&Access::SavedData),
    }
}

/// Checked again: this version of the app may have other texts than the one that
/// admitted the catalogs.
fn checked_app_catalogs(id: &str, catalogs: Vec<AppCatalog>) -> Vec<PluginAppCatalog> {
    catalogs
        .into_iter()
        .map(|catalog| PluginAppCatalog {
            plugin_id: id.to_string(),
            entries: lang_catalog::load_app_catalog(&catalog.text)
                .into_iter()
                .map(|(id, text)| AppCatalogEntry { id, text })
                .collect(),
            locale: catalog.locale,
            autonym: catalog.autonym,
        })
        .collect()
}

/// Removes the installed plugin `id`.
pub fn remove(id: &str) -> Result<(), String> {
    let _publication = state_crypt::publication_guard();
    let _state = crate::storage::app_state_lock(&datadir())?;
    remove_bundle(id)
}

fn remove_bundle(id: &str) -> Result<(), String> {
    let path = bundle_path(id)?;
    let temporary = path.with_extension("tmp");
    for entry in [&temporary, &path] {
        match fs::remove_file(entry) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", entry.display())),
        }
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        match fs::File::open(parent) {
            Ok(directory) => directory
                .sync_all()
                .map_err(|error| format!("Bundle deletion durability failed: {error}"))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("Bundle deletion durability failed: {error}")),
        }
    }
    Ok(())
}

// ===== Bridge =====

/// What a failed installation answers.
pub(crate) fn failed(error: String) -> PluginInstallResult {
    PluginInstallResult {
        is_ok: false,
        plugin_id: String::new(),
        name: String::new(),
        version: String::new(),
        digest: String::new(),
        trust: PluginTrust::Unsigned,
        stop: PluginStop::None,
        admission: PluginAdmission::Install,
        error,
    }
}

pub fn plugin_install(path: String, confirmed: String, host: PluginHost) -> PluginInstallResult {
    read_dropped(Path::new(&path), &host.into())
        .and_then(|contents| install(contents, false, &confirmed))
        .unwrap_or_else(failed)
}

pub fn plugin_accept_stop(plugin_id: String) -> String {
    accept_stop(&plugin_id).err().unwrap_or_default()
}

pub fn plugin_bundles() -> Vec<String> {
    list()
}

pub fn plugin_library(plugin_id: String) -> PluginLibraryResult {
    match open(&plugin_id) {
        Ok(opened) => PluginLibraryResult {
            is_ok: true,
            library_name: opened.library_name,
            library: opened.library,
            access: granted(&opened.access),
            has_answered_access: opened.answered_access.is_some(),
            answered_access: granted(&opened.answered_access.unwrap_or_default()),
            catalogs: opened
                .catalogs
                .into_iter()
                .map(|(name, text)| PluginCatalog { name, text })
                .collect(),
            app_catalogs: checked_app_catalogs(&plugin_id, opened.app_catalogs),
            error: String::new(),
        },
        Err(error) => PluginLibraryResult {
            is_ok: false,
            library_name: String::new(),
            library: Vec::new(),
            access: granted(&BTreeSet::new()),
            has_answered_access: false,
            answered_access: granted(&BTreeSet::new()),
            catalogs: Vec::new(),
            app_catalogs: Vec::new(),
            error,
        },
    }
}

pub fn plugin_app_catalogs() -> Vec<PluginAppCatalog> {
    let mut enabled = app_state::app_enabled_plugins();
    enabled.sort();
    let mut catalogs = Vec::new();
    for id in enabled {
        // Built-in plugins have no bundle.
        let path = match bundle_path(&id) {
            Ok(path) if path.exists() => path,
            _ => continue,
        };
        let bundle = read_bundle(&path).and_then(|bundle| {
            Store::load()?.check_runs(&bundle.build())?;
            Ok(bundle)
        });
        match bundle {
            Ok(bundle) => catalogs.extend(checked_app_catalogs(&id, bundle.app_catalogs)),
            Err(e) => log::error!("app catalogs of '{id}': {e}"),
        }
    }
    catalogs
}

pub fn plugin_remove(plugin_id: String) -> String {
    uninstall(&plugin_id).err().unwrap_or_default()
}

fn uninstall(id: &str) -> Result<(), String> {
    crate::storage::removal_transaction(|| uninstall_locked(id))
}

fn uninstall_locked(id: &str) -> Result<(), String> {
    let phase = app_state::plugin_removal_phase(id)?.ok_or("plugin removal was not prepared")?;
    if phase <= RemovalPhase::PrivateData {
        app_state::advance_plugin_removal_locked(id, RemovalPhase::PrivateData).map_err(
            |error| {
                format!(
                "Could not persist private-data cleanup phase; data and bundle retained: {error}"
            )
            },
        )?;
        crate::storage::purge_plugin_locked(id).map_err(|error| {
            format!("Private data cleanup failed; plugin remains disabled: {error}")
        })?;
    }
    if phase <= RemovalPhase::Bundle {
        app_state::advance_plugin_removal_locked(id, RemovalPhase::Bundle).map_err(|error| {
            format!("Private data cleared; could not persist bundle-cleanup phase: {error}")
        })?;
        remove_bundle(id)
            .map_err(|error| format!("Private data cleared; bundle removal failed: {error}"))?;
    }
    app_state::advance_plugin_removal_locked(id, RemovalPhase::Bookkeeping).map_err(|error| {
        format!("Bundle and private data removed; could not persist bookkeeping phase: {error}")
    })?;
    app_state::finish_plugin_removal_locked(id).map_err(|error| {
        format!("Bundle and private data removed; bookkeeping save failed: {error}")
    })
}
