//! The list of plugins the store serves: what the plugin repo holds, in one document, with
//! the alerts of the store.

use std::{cmp::Ordering, collections::BTreeSet};

use bitcoin::{
    hashes::{sha256, Hash},
    secp256k1::XOnlyPublicKey,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    admission::Compatibility,
    bundle::{Contents, MAX_ARCHIVE_BYTES},
    manifest::{check_access, valid_name, Access},
    trusted::trusted_keys,
};

/// The version of the list: a change an older Reckless cannot read takes another.
pub const LIST_VERSION: u32 = 1;

const MAX_LINE_BYTES: usize = 4096;
const MAX_TEXT_BYTES: usize = 64 * 1024;

/// Where a list comes from, and so what it may say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// The plugin repo, with what is not released yet.
    Repo,
    Store,
    /// A store on this machine, which may give its files.
    LocalStore,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    pub plugins: Vec<Plugin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plugin {
    pub id: String,
    #[serde(flatten)]
    pub about: About,
    /// Markdown.
    pub description: String,
    /// Newest first. At least one once listed.
    pub versions: Vec<Release>,
}

/// What `plugin.toml` says of a plugin, written by hand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub name: String,
    /// One sentence.
    pub summary: String,
    pub category: Category,
    /// An SPDX identifier.
    pub license: String,
    /// Where its source is.
    pub repository: String,
    pub author: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Account,
    Chain,
    Feed,
    Signer,
    Theme,
    Tool,
    Translation,
}

/// One version of a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    #[serde(flatten)]
    pub details: ReleaseDetails,
}

/// What `<version>.toml` says of it, read from its bundles but for `changes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDetails {
    pub author_key: XOnlyPublicKey,
    pub access: Vec<Access>,
    /// What changed since the version before.
    #[serde(default)]
    pub changes: String,
    /// Shown, and not installed from the store.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub frozen: bool,
    /// One per platform.
    pub files: Vec<File>,
}

/// One bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    /// Where Reckless downloads it. None in the plugin repo until it is released: it is not
    /// listed before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Of the whole file, signatures included.
    pub sha256: sha256::Hash,
    pub size: u64,
    /// Of its content, whoever signed it.
    pub digest: sha256::Hash,
    /// Who reviewed it.
    #[serde(default)]
    pub reviewers: Vec<XOnlyPublicKey>,
    /// What it runs on, anything when missing: a plugin that only translates the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Compatibility>,
}

impl File {
    /// What the list says of the signed bundle `bytes`, downloaded from `url`.
    pub fn of(bytes: &[u8], contents: &Contents, url: &str) -> Result<Self, String> {
        let signatures = contents
            .signatures
            .as_ref()
            .ok_or("the bundle is not signed by its author")?;
        Ok(File {
            url: url.to_string(),
            sha256: sha256::Hash::hash(bytes),
            size: bytes.len() as u64,
            digest: contents.digest,
            reviewers: signatures.reviewers(),
            target: contents.manifest.compatibility().cloned(),
        })
    }

    /// Reads the bundle `bytes`, which must be what the list says of this file of `release`
    /// of `plugin`. Its library is admitted for `host`, or only for itself without one.
    pub fn open(
        &self,
        plugin: &Plugin,
        release: &Release,
        bytes: &[u8],
        host: Option<&Compatibility>,
    ) -> Result<Contents, String> {
        let url = &self.url;
        if sha256::Hash::hash(bytes) != self.sha256 {
            return Err(format!("{url}: its SHA-256 is another one"));
        }
        let contents = Contents::read(bytes, host).map_err(|e| format!("{url}: {e}"))?;
        let manifest = &contents.manifest;
        for (field, found, listed) in [
            ("id", &manifest.id, &plugin.id),
            ("name", &manifest.name, &plugin.about.name),
            ("author", &manifest.author, &plugin.about.author),
            ("version", &manifest.version, &release.version),
        ] {
            if found != listed {
                return Err(format!(
                    "{url}: its {field} is '{found}', listed as '{listed}'"
                ));
            }
        }
        let author_key = contents.signatures.as_ref().map(|s| s.author.key);
        if author_key != Some(release.details.author_key) {
            return Err(format!("{url}: signed by another author key"));
        }
        if manifest.access != release.details.access {
            return Err(format!("{url}: its access is listed otherwise"));
        }
        if File::of(bytes, &contents, url)? != *self {
            return Err(format!("{url}: the list describes another bundle"));
        }
        Ok(contents)
    }

    /// A key Reckless trusts signed it, as its `author` or as a reviewer, as far as the list
    /// says.
    pub fn is_reviewed(&self, author: &XOnlyPublicKey) -> bool {
        self.reviewers
            .iter()
            .chain([author])
            .any(|key| trusted_keys().contains(key))
    }

    fn platform(&self) -> Option<(&str, &str)> {
        self.target
            .as_ref()
            .map(|target| (target.target_os.as_str(), target.target_arch.as_str()))
    }

    fn check(&self, origin: Origin) -> Result<(), String> {
        if origin != Origin::Repo || !self.url.is_empty() {
            check_url(&self.url, origin == Origin::LocalStore)?;
        }
        if self.size == 0 || self.size > MAX_ARCHIVE_BYTES {
            return Err(format!("the size {} of '{}'", self.size, self.url));
        }
        Ok(())
    }
}

fn check_text(field: &str, text: &str, limit: usize, lines: bool) -> Result<(), String> {
    if text.len() > limit
        || text.trim() != text
        || text
            .chars()
            .any(|c| c.is_control() && !(lines && matches!(c, '\n' | '\t')))
    {
        return Err(format!("invalid {field}"));
    }
    Ok(())
}

/// An address Reckless may open: HTTPS, or this machine for a `local` store.
pub fn check_url(url: &str, local: bool) -> Result<(), String> {
    let allowed = url.starts_with("https://") || (local && url.starts_with("http://127.0.0.1:"));
    if !allowed
        || url.len() > MAX_LINE_BYTES
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || url.contains(['"', '\'', '<', '>', '\\'])
    {
        return Err(format!("the address '{url}' is not https://"));
    }
    Ok(())
}

/// The order of two versions, a version that is not one before any that is.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    Version::parse(a).ok().cmp(&Version::parse(b).ok())
}

impl Release {
    fn check(&self, origin: Origin) -> Result<(), String> {
        Version::parse(&self.version).map_err(|e| format!("version '{}': {e}", self.version))?;
        let details = &self.details;
        check_access(&details.access)?;
        check_text("changes", &details.changes, MAX_TEXT_BYTES, true)?;
        if details.files.is_empty() {
            return Err("no file".into());
        }
        for (index, file) in details.files.iter().enumerate() {
            file.check(origin)?;
            if details.files[..index]
                .iter()
                .any(|other| other.platform() == file.platform())
            {
                return Err(format!("two files for {:?}", file.platform()));
            }
        }
        Ok(())
    }
}

impl Plugin {
    fn check(&self, origin: Origin) -> Result<(), String> {
        if !valid_name(&self.id) {
            return Err("invalid id".into());
        }
        let about = &self.about;
        for (field, text) in [
            ("name", &about.name),
            ("summary", &about.summary),
            ("license", &about.license),
            ("author", &about.author),
        ] {
            check_text(field, text, MAX_LINE_BYTES, false)?;
            if text.is_empty() {
                return Err(format!("no {field}"));
            }
        }
        check_url(&about.repository, false)?;
        check_text("description", &self.description, MAX_TEXT_BYTES, true)?;
        if self.versions.is_empty() && origin != Origin::Repo {
            return Err("no version".into());
        }
        for release in &self.versions {
            release
                .check(origin)
                .map_err(|e| format!("{}: {e}", release.version))?;
        }
        for pair in self.versions.windows(2) {
            if compare_versions(&pair[0].version, &pair[1].version) != Ordering::Greater {
                return Err(format!(
                    "{} is listed before {}",
                    pair[0].version, pair[1].version
                ));
            }
        }
        Ok(())
    }
}

impl Index {
    /// What is released: each file with an address, and the versions and the plugins that have
    /// one.
    pub fn listed(mut self) -> Self {
        for plugin in &mut self.plugins {
            for release in &mut plugin.versions {
                release.details.files.retain(|file| !file.url.is_empty());
            }
            plugin.versions.retain(|r| !r.details.files.is_empty());
        }
        self.plugins.retain(|plugin| !plugin.versions.is_empty());
        self
    }

    /// Checks all the plugin repo says but the bundles themselves.
    pub fn check(&self) -> Result<(), String> {
        for (index, plugin) in self.plugins.iter().enumerate() {
            plugin
                .check(Origin::Repo)
                .map_err(|e| format!("plugin '{}': {e}", plugin.id))?;
            if self.plugins[..index]
                .iter()
                .any(|other| other.id.eq_ignore_ascii_case(&plugin.id))
            {
                return Err(format!("plugin '{}' is listed twice", plugin.id));
            }
        }
        Ok(())
    }
}

/// The store's answer, as Reckless reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct List {
    pub plugins: Vec<Plugin>,
    /// The ids of those with something this version of Reckless does not know: what it does
    /// not find of them may still be listed.
    pub partial: BTreeSet<String>,
    /// Signatures by these keys count for nothing.
    pub disabled_keys: BTreeSet<XOnlyPublicKey>,
    /// The digests of the builds known to do harm.
    pub malicious: BTreeSet<sha256::Hash>,
}

#[derive(Deserialize)]
struct RawList {
    version: u32,
    plugins: Vec<Map<String, Value>>,
    disabled_keys: BTreeSet<XOnlyPublicKey>,
    malicious: BTreeSet<sha256::Hash>,
}

/// The versions of `plugin` that can be read, the others dropped. Whether one was.
fn keep_known_versions(plugin: &mut Map<String, Value>, origin: Origin) -> bool {
    let Some(Value::Array(versions)) = plugin.get_mut("versions") else {
        return false;
    };
    let count = versions.len();
    versions.retain(|version| {
        serde_json::from_value::<Release>(version.clone())
            .is_ok_and(|release| release.check(origin).is_ok())
    });
    versions.len() < count
}

impl List {
    /// Reads the store's answer. A plugin or a version a newer store describes otherwise is
    /// left out: the alerts are still read.
    pub fn parse(bytes: &[u8], local: bool) -> Result<Self, String> {
        let origin = if local {
            Origin::LocalStore
        } else {
            Origin::Store
        };
        let raw: RawList =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid plugin list: {e}"))?;
        if raw.version != LIST_VERSION {
            return Err(format!(
                "plugin list version {}, expected {LIST_VERSION}",
                raw.version
            ));
        }
        let mut list = List {
            disabled_keys: raw.disabled_keys,
            malicious: raw.malicious,
            ..Default::default()
        };
        for mut entry in raw.plugins {
            let id = entry.get("id").and_then(Value::as_str);
            let id = id.unwrap_or_default().to_string();
            let dropped = keep_known_versions(&mut entry, origin);
            let plugin = serde_json::from_value::<Plugin>(Value::Object(entry))
                .map_err(|e| e.to_string())
                .and_then(|plugin| plugin.check(origin).map(|()| plugin));
            match plugin {
                Ok(plugin) if !list.plugins.iter().any(|other| other.id == plugin.id) => {
                    list.plugins.push(plugin);
                    if dropped {
                        list.partial.insert(id);
                    }
                }
                _ => {
                    list.partial.insert(id);
                }
            }
        }
        Ok(list)
    }

    pub fn plugin(&self, id: &str) -> Option<&Plugin> {
        self.plugins.iter().find(|plugin| plugin.id == id)
    }
}

#[cfg(test)]
mod tests;
