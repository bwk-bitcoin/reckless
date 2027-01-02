//! The plugin store: the list of plugins bwk-bitcoin.com serves, its alerts, and what they
//! and the signatures of a bundle let it do here.
//!
//! The list says where the bundles are and is trusted for its alerts only: a bundle is
//! reviewed when its own signature by a key built in Reckless says so. Nothing about the
//! plugins installed is ever sent.

use std::{
    collections::BTreeSet,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use reckless_plugin_format::{
    admission::{Compatibility, Fit},
    bundle::MAX_ARCHIVE_BYTES,
    download,
    index::{check_url, compare_versions, Category, File, List, Plugin, Release},
    sha256,
    signature::Signatures,
    trusted::trusted_keys,
    XOnlyPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::{
    config::datadir,
    ffi::{
        PluginAdmission, PluginHost, PluginInstallResult, PluginMark, PluginStop, PluginStoreView,
        PluginTrust, StoreCategory, StoreFit, StorePlugin, StoreRefresh, StoreSettings,
        StoreVersion,
    },
    plugin_bundle::{self, granted},
    state_crypt,
    storage::app_state_lock,
};

const LIST_URL: &str = "https://bwk-bitcoin.com/plugins/api/list";
/// The address of a store on this machine, `http://127.0.0.1:...`, to try one.
const LOCAL_LIST_URL: &str = "RECKLESS_LOCAL_STORE";
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;

/// Why a plugin is stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Malicious,
    /// A key that signed it is disabled, and no other trusted one reviewed it.
    Key,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Refresh {
    #[default]
    Manual,
    Startup,
    Periodic,
}

/// What `store.bip138` holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Saved {
    refresh: Refresh,
    allow_unreviewed: bool,
    /// Unix time, 0 before the first list.
    fetched_at: u64,
    /// The last list, as the store sent it.
    list: String,
    /// Every key a list ever disabled.
    disabled_keys: BTreeSet<XOnlyPublicKey>,
    /// The builds the user runs all the same, each for one reason.
    accepted: BTreeSet<(sha256::Hash, Reason)>,
}

/// Who signed a build: what a bundle proves, or what the list says of one.
pub(crate) struct Signers {
    author: Option<XOnlyPublicKey>,
    reviewers: Vec<XOnlyPublicKey>,
}

/// One build of a plugin.
pub(crate) struct Build<'a> {
    pub id: &'a str,
    pub version: &'a str,
    pub digest: sha256::Hash,
    pub signers: Signers,
}

impl Signers {
    pub(crate) fn of(signatures: Option<&Signatures>) -> Self {
        Self {
            author: signatures.map(|signatures| signatures.author.key),
            reviewers: signatures.map(Signatures::reviewers).unwrap_or_default(),
        }
    }
}

pub(crate) struct Store {
    saved: Saved,
    list: List,
    trusted: Vec<XOnlyPublicKey>,
}

fn path() -> PathBuf {
    datadir().join("store.bip138")
}

fn trusted() -> Vec<XOnlyPublicKey> {
    let keys = trusted_keys().to_vec();
    // The crate's own tests have a reviewer too.
    #[cfg(test)]
    let keys = [keys, vec![tests::key(tests::REVIEWER)]].concat();
    keys
}

/// Where the list is, and whether it is on this machine.
fn list_url() -> (String, bool) {
    match std::env::var(LOCAL_LIST_URL) {
        // HTTPS too is refused here: nothing else may stand for the store.
        Ok(url) if url.starts_with("http://") && check_url(&url, true).is_ok() => (url, true),
        _ => (LIST_URL.to_string(), false),
    }
}

impl Saved {
    /// One that does not open is started over, as a first list: the next one brings every
    /// alert again.
    fn load() -> Result<Self, String> {
        let text = match state_crypt::read_state(&path()) {
            Ok(text) => text.unwrap_or_default(),
            Err(error) if state_crypt::holds_key() => {
                log::error!("plugin store: {error}");
                String::new()
            }
            Err(error) => return Err(error),
        };
        if text.is_empty() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|error| {
            log::error!("plugin store: {error}");
            Self::default()
        }))
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_string(self).map_err(|e| e.to_string())?;
        state_crypt::write_state_durable(&path(), &text)
    }

    fn change(change: impl FnOnce(&mut Self)) -> Result<(), String> {
        let _publication = state_crypt::publication_guard();
        let _state = app_state_lock(&datadir())?;
        let mut saved = Self::load()?;
        change(&mut saved);
        saved.save()
    }

    /// Takes `text`, which reads as `list`.
    fn take_list(&mut self, text: String, list: &List, now: u64) {
        self.disabled_keys
            .extend(list.disabled_keys.iter().copied());
        self.list = text;
        self.fetched_at = now;
    }
}

impl Store {
    pub(crate) fn load() -> Result<Self, String> {
        Ok(Self::of(Saved::load()?, trusted()))
    }

    fn of(saved: Saved, trusted: Vec<XOnlyPublicKey>) -> Self {
        let list = if saved.list.is_empty() {
            List::default()
        } else {
            let (_, local) = list_url();
            List::parse(saved.list.as_bytes(), local).unwrap_or_else(|error| {
                log::error!("the saved plugin list: {error}");
                List::default()
            })
        };
        Self {
            saved,
            list,
            trusted,
        }
    }

    fn is_disabled(&self, key: &XOnlyPublicKey) -> bool {
        self.saved.disabled_keys.contains(key)
    }

    /// A signature by a disabled key counts for nothing. What a trusted key signs is reviewed,
    /// as its author too.
    pub(crate) fn trust(&self, signers: &Signers) -> PluginTrust {
        let reviewed = signers
            .reviewers
            .iter()
            .chain(&signers.author)
            .any(|key| self.trusted.contains(key) && !self.is_disabled(key));
        if reviewed {
            PluginTrust::Reviewed
        } else if signers.author.is_some_and(|key| !self.is_disabled(&key)) {
            PluginTrust::External
        } else {
            PluginTrust::Unsigned
        }
    }

    /// Why `build` must not run, whatever the user accepted. A plugin installed for its
    /// review does not go on with its author's signature alone.
    fn reason(&self, build: &Build) -> Option<Reason> {
        if self.list.malicious.contains(&build.digest) {
            return Some(Reason::Malicious);
        }
        let signers = &build.signers;
        let disabled = signers.author.is_some_and(|key| self.is_disabled(&key))
            || signers
                .reviewers
                .iter()
                .any(|key| self.trusted.contains(key) && self.is_disabled(key));
        (disabled && self.trust(signers) != PluginTrust::Reviewed).then_some(Reason::Key)
    }

    fn is_accepted(&self, build: &Build, reason: Reason) -> bool {
        self.saved.accepted.contains(&(build.digest, reason))
    }

    /// Refuses a stopped build the user did not accept.
    pub(crate) fn check_runs(&self, build: &Build) -> Result<(), String> {
        match self.reason(build) {
            Some(reason) if !self.is_accepted(build, reason) => Err(match reason {
                Reason::Malicious => "this plugin is known to be malicious",
                Reason::Key => "a key that signed this plugin was disabled",
            }
            .into()),
            _ => Ok(()),
        }
    }

    /// Whether `new` may be installed in place of `installed`.
    pub(crate) fn admit(
        &self,
        new: &Build,
        installed: Option<&Build>,
        from_store: bool,
    ) -> PluginAdmission {
        if self.list.malicious.contains(&new.digest) {
            return PluginAdmission::Malicious;
        }
        let trust = self.trust(&new.signers);
        if trust == PluginTrust::Reviewed {
            return PluginAdmission::Install;
        }
        let author = installed.and_then(|installed| installed.signers.author);
        if author.is_some() && author != new.signers.author {
            return PluginAdmission::OtherAuthor;
        }
        let allowed = if from_store {
            trust == PluginTrust::External
        } else {
            self.saved.allow_unreviewed
        };
        if allowed {
            PluginAdmission::Confirm
        } else {
            PluginAdmission::Unreviewed
        }
    }

    pub(crate) fn stop(&self, build: &Build) -> PluginStop {
        match self.reason(build) {
            None => PluginStop::None,
            Some(Reason::Malicious) => PluginStop::Malicious,
            Some(Reason::Key) => PluginStop::Key,
        }
    }

    /// Lets `build` run in spite of why it is stopped, this reason only.
    pub(crate) fn accept(mut self, build: &Build) -> Result<(), String> {
        match self.reason(build) {
            Some(reason) if self.saved.accepted.insert((build.digest, reason)) => self.saved.save(),
            _ => Ok(()),
        }
    }

    /// The newest version that could replace `installed`.
    fn update(&self, installed: &Build, host: &Compatibility) -> Option<&Release> {
        let plugin = self.list.plugin(installed.id)?;
        plugin.versions.iter().find(|release| {
            !release.details.frozen
                && compare_versions(&release.version, installed.version).is_gt()
                && matches!(file_for(release, host), Ok(file) if matches!(
                    self.admit(&listed(plugin, release, file), Some(installed), true),
                    PluginAdmission::Install | PluginAdmission::Confirm
                ))
        })
    }

    /// The list no longer has `build`. Not said of a plugin the list describes in a way this
    /// Reckless does not read.
    fn is_unlisted(&self, build: &Build) -> bool {
        let listed = self.list.plugin(build.id).is_some_and(|plugin| {
            plugin
                .versions
                .iter()
                .flat_map(|release| &release.details.files)
                .any(|file| file.digest == build.digest)
        });
        self.saved.fetched_at != 0 && !listed && !self.list.partial.contains(build.id)
    }

    /// What the Plugin Manager says of an installed build.
    /// `opened` is the one opened last.
    pub(crate) fn mark(
        &self,
        build: &Build,
        opened: Option<&Build>,
        from_store: bool,
        host: &Compatibility,
    ) -> PluginMark {
        PluginMark {
            trust: self.trust(&build.signers),
            stop: self.stop(build),
            is_accepted: self
                .reason(build)
                .is_some_and(|reason| self.is_accepted(build, reason)),
            is_opened_stopped: opened.is_some_and(|opened| self.check_runs(opened).is_err()),
            is_unlisted: from_store && self.is_unlisted(build),
            update: self
                .update(build, host)
                .map(|release| release.version.clone())
                .unwrap_or_default(),
        }
    }
}

fn listed<'a>(plugin: &'a Plugin, release: &'a Release, file: &File) -> Build<'a> {
    Build {
        id: &plugin.id,
        version: &release.version,
        digest: file.digest,
        signers: Signers {
            author: Some(release.details.author_key),
            reviewers: file.reviewers.clone(),
        },
    }
}

/// The file of `release` that runs on `host`, or why none does.
fn file_for<'a>(release: &'a Release, host: &Compatibility) -> Result<&'a File, StoreFit> {
    let mut misfit = StoreFit::OtherPlatform;
    for file in &release.details.files {
        match file.target.as_ref().map_or(Fit::Fits, |t| t.fit(host)) {
            Fit::Fits => return Ok(file),
            Fit::OtherInterface => misfit = StoreFit::OtherInterface,
            Fit::OtherPlatform => {}
        }
    }
    Err(misfit)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Downloads the list and keeps it. What fails changes nothing.
fn refresh() -> Result<(), String> {
    let (url, local) = list_url();
    let bytes = download::get(&url, MAX_LIST_BYTES, local)?;
    let list = List::parse(&bytes, local)?;
    let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
    Saved::change(|saved| saved.take_list(text, &list, now()))
}

/// Downloads the version `version` of the plugin `id` and installs it, as
/// `plugin_bundle::install`.
fn install(
    id: &str,
    version: &str,
    confirmed: &str,
    host: &Compatibility,
) -> Result<PluginInstallResult, String> {
    let store = Store::load()?;
    let plugin = store.list.plugin(id).ok_or("the plugin is not listed")?;
    let release = plugin
        .versions
        .iter()
        .find(|release| release.version == version)
        .ok_or("the version is not listed")?;
    if release.details.frozen {
        return Err("this version is frozen: it cannot be installed from the store".into());
    }
    let file =
        file_for(release, host).map_err(|_| "this version is not built for this Reckless")?;
    let (_, local) = list_url();
    let bytes = download::get(&file.url, file.size.min(MAX_ARCHIVE_BYTES), local)?;
    let contents = file.open(plugin, release, &bytes, Some(host))?;
    plugin_bundle::install(contents, true, confirmed)
}

// ===== Bridge =====

impl From<PluginHost> for Compatibility {
    fn from(host: PluginHost) -> Self {
        Self {
            iid: host.iid,
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
            qt_major: host.qt_major,
            qt_minor: host.qt_minor,
            arch_requirements: host.arch_requirements,
        }
    }
}

impl From<Refresh> for StoreRefresh {
    fn from(refresh: Refresh) -> Self {
        match refresh {
            Refresh::Manual => StoreRefresh::Manual,
            Refresh::Startup => StoreRefresh::Startup,
            Refresh::Periodic => StoreRefresh::Periodic,
        }
    }
}

impl From<StoreRefresh> for Refresh {
    fn from(refresh: StoreRefresh) -> Self {
        match refresh {
            StoreRefresh::Startup => Refresh::Startup,
            StoreRefresh::Periodic => Refresh::Periodic,
            _ => Refresh::Manual,
        }
    }
}

impl From<Category> for StoreCategory {
    fn from(category: Category) -> Self {
        match category {
            Category::Account => StoreCategory::Account,
            Category::Chain => StoreCategory::Chain,
            Category::Feed => StoreCategory::Feed,
            Category::Signer => StoreCategory::Signer,
            Category::Theme => StoreCategory::Theme,
            Category::Tool => StoreCategory::Tool,
            Category::Translation => StoreCategory::Translation,
        }
    }
}

impl Store {
    fn settings(&self) -> StoreSettings {
        StoreSettings {
            refresh: self.saved.refresh.into(),
            allow_unreviewed: self.saved.allow_unreviewed,
        }
    }

    fn version_view(
        &self,
        plugin: &Plugin,
        release: &Release,
        installed: Option<&Build>,
        host: &Compatibility,
    ) -> StoreVersion {
        let found = file_for(release, host);
        // One that does not fit is still shown, as any of its files is.
        let file = found.ok().or_else(|| release.details.files.first());
        let build = file.map(|file| listed(plugin, release, file));
        StoreVersion {
            version: release.version.clone(),
            author_key: release.details.author_key.to_string(),
            access: granted(&release.details.access.iter().copied().collect()),
            changes: release.details.changes.clone(),
            fit: match found {
                _ if release.details.frozen => StoreFit::Frozen,
                Ok(_) => StoreFit::Fits,
                Err(misfit) => misfit,
            },
            iid: file
                .and_then(|file| file.target.as_ref())
                .map(|target| target.iid.clone())
                .unwrap_or_default(),
            size: file.map_or(0, |file| file.size),
            digest: file.map(|file| file.digest.to_string()).unwrap_or_default(),
            trust: build
                .as_ref()
                .map_or(PluginTrust::Unsigned, |build| self.trust(&build.signers)),
            stop: build
                .as_ref()
                .map_or(PluginStop::None, |build| self.stop(build)),
            admission: build.as_ref().map_or(PluginAdmission::Unreviewed, |build| {
                self.admit(build, installed, true)
            }),
            is_installed: build
                .as_ref()
                .zip(installed)
                .is_some_and(|(build, installed)| build.digest == installed.digest),
        }
    }

    fn view(&self, host: &Compatibility) -> PluginStoreView {
        let bundles = plugin_bundle::installed();
        let installed: Vec<_> = bundles.iter().map(|bundle| bundle.build()).collect();
        let plugins = self.list.plugins.iter().map(|plugin| {
            let installed = installed.iter().find(|build| build.id == plugin.id);
            StorePlugin {
                id: plugin.id.clone(),
                name: plugin.about.name.clone(),
                summary: plugin.about.summary.clone(),
                category: plugin.about.category.into(),
                license: plugin.about.license.clone(),
                repository: plugin.about.repository.clone(),
                author: plugin.about.author.clone(),
                description: plugin.description.clone(),
                installed_version: installed
                    .map(|build| build.version.to_string())
                    .unwrap_or_default(),
                update: installed
                    .and_then(|build| self.update(build, host))
                    .map(|release| release.version.clone())
                    .unwrap_or_default(),
                versions: plugin
                    .versions
                    .iter()
                    .map(|release| self.version_view(plugin, release, installed, host))
                    .collect(),
            }
        });
        PluginStoreView {
            is_ok: true,
            error: String::new(),
            settings: self.settings(),
            fetched_at: self.saved.fetched_at,
            plugins: plugins.collect(),
        }
    }
}

pub fn plugin_store_view(host: PluginHost) -> PluginStoreView {
    match Store::load() {
        Ok(store) => store.view(&host.into()),
        Err(error) => PluginStoreView {
            is_ok: false,
            error,
            settings: StoreSettings {
                refresh: StoreRefresh::Manual,
                allow_unreviewed: false,
            },
            fetched_at: 0,
            plugins: Vec::new(),
        },
    }
}

pub fn plugin_store_refresh() -> String {
    refresh().err().unwrap_or_default()
}

pub fn plugin_store_set_settings(settings: StoreSettings) -> String {
    Saved::change(|saved| {
        saved.refresh = settings.refresh.into();
        saved.allow_unreviewed = settings.allow_unreviewed;
    })
    .err()
    .unwrap_or_default()
}

pub fn plugin_store_install(
    plugin_id: String,
    version: String,
    confirmed: String,
    host: PluginHost,
) -> PluginInstallResult {
    install(&plugin_id, &version, &confirmed, &host.into()).unwrap_or_else(plugin_bundle::failed)
}

#[cfg(test)]
pub(crate) mod tests;
