//! The list of plugins the store serves: what the plugin repo holds, in one document.

use std::cmp::Ordering;

use bitcoin::{hashes::sha256, secp256k1::XOnlyPublicKey};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{
    admission::Compatibility,
    bundle::MAX_ARCHIVE_BYTES,
    manifest::{check_access, valid_name, Access},
    trusted::trusted_keys,
};

const MAX_LINE_BYTES: usize = 4096;
const MAX_TEXT_BYTES: usize = 64 * 1024;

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
    /// Newest first, at least one.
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
    /// One per platform.
    pub files: Vec<File>,
}

/// One bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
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
    /// A reviewer Reckless trusts stands for it, as far as the list says.
    pub fn is_reviewed(&self) -> bool {
        self.reviewers
            .iter()
            .any(|key| trusted_keys().contains(key))
    }

    fn platform(&self) -> Option<(&str, &str)> {
        self.target
            .as_ref()
            .map(|target| (target.target_os.as_str(), target.target_arch.as_str()))
    }

    fn check(&self, local: bool) -> Result<(), String> {
        check_url(&self.url, local)?;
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
    fn check(&self, local: bool) -> Result<(), String> {
        Version::parse(&self.version).map_err(|e| format!("version '{}': {e}", self.version))?;
        let details = &self.details;
        check_access(&details.access)?;
        check_text("changes", &details.changes, MAX_TEXT_BYTES, true)?;
        if details.files.is_empty() {
            return Err("no file".into());
        }
        for (index, file) in details.files.iter().enumerate() {
            file.check(local)?;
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
    fn check(&self, local: bool) -> Result<(), String> {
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
        if self.versions.is_empty() {
            return Err("no version".into());
        }
        for release in &self.versions {
            release
                .check(local)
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
    /// Checks all it says but the bundles themselves. `local` allows files of this machine.
    pub fn check(&self, local: bool) -> Result<(), String> {
        for (index, plugin) in self.plugins.iter().enumerate() {
            plugin
                .check(local)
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
