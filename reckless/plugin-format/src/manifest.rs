//! The bundle's `manifest.json`.

use serde::{Deserialize, Serialize};

use crate::{
    admission::Compatibility,
    archive::Archive,
    text::{check_autonym, valid_locale},
};

pub const FORMAT_VERSION: u32 = 1;
pub const MANIFEST: &str = "manifest.json";
pub(crate) const PAYLOAD_DIR: &str = "payload/";
pub(crate) const CATALOG_DIR: &str = "i18n/";
/// Where the catalogs of the app itself are, apart from the plugin's own.
const APP_CATALOG_DIR: &str = "i18n/app/";
pub const CATALOG_PREFIX: &str = "reckless_";
pub const CATALOG_SUFFIX: &str = ".lang";

const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub(crate) const MAX_TRANSLATIONS: usize = 64;
pub(crate) const MAX_APP_TRANSLATIONS: usize = 64;
const MAX_TEXT_BYTES: usize = 4096;

/// Duplicate and unknown keys are refused at every depth: every object is a typed struct.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub capabilities: Vec<String>,
    /// What the plugin may ask the user for: a call needing anything else is refused.
    pub access: Vec<Access>,
    pub entry: ManifestEntry,
    /// Archive paths of the catalogs, `i18n/reckless_<locale>.lang`.
    pub translations: Vec<String>,
    /// The languages the plugin gives the app itself, one catalog each,
    /// `i18n/app/reckless_<locale>.lang`.
    pub app_translations: Vec<AppTranslation>,
}

/// One grant of an external plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// `IAccount`, on every account.
    Accounts,
    /// Setting labels, with `Accounts`.
    Labels,
    /// Reading, adding and changing the saved PSBTs, with `Accounts`.
    Psbts,
    /// `IKeys`.
    Keys,
    /// The plugin's own saved state.
    SavedData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppTranslation {
    /// As Qt names it: `nl`, `pt_BR`, `zh_Hant`.
    pub locale: String,
    /// The language's own name, for the language selector.
    pub autonym: String,
}

impl AppTranslation {
    /// The archive path of its catalog.
    pub fn path(&self) -> String {
        format!(
            "{APP_CATALOG_DIR}{CATALOG_PREFIX}{}{CATALOG_SUFFIX}",
            self.locale
        )
    }
}

/// How the host runs the plugin: an in-process library, or nothing to run for a plugin
/// that only translates the app. Other kinds are refused.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManifestEntry {
    Native {
        /// Archive path of the library, `payload/<file name>`.
        library: String,
        compatibility: Compatibility,
    },
    /// No library: catalogs only.
    Translation {},
}

fn library_suffix(target_os: &str) -> Option<&'static str> {
    match target_os {
        "linux" => Some(".so"),
        "windows" => Some(".dll"),
        "macos" => Some(".dylib"),
        _ => None,
    }
}

/// A plugin id, a library file name or a catalog locale.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn check_text(field: &str, text: &str) -> Result<(), String> {
    if text.is_empty()
        || text.trim() != text
        || text.len() > MAX_TEXT_BYTES
        || text.chars().any(char::is_control)
    {
        return Err(format!("invalid manifest {field}"));
    }
    Ok(())
}

fn check_unique(field: &str, items: &[String]) -> Result<(), String> {
    for (index, item) in items.iter().enumerate() {
        if items[..index].contains(item) {
            return Err(format!("duplicate manifest {field} '{item}'"));
        }
    }
    Ok(())
}

fn check_compatibility(library: &str, declared: &Compatibility) -> Result<(), String> {
    check_text("entry IID", &declared.iid)?;
    let suffix = library_suffix(&declared.target_os)
        .ok_or_else(|| format!("unsupported manifest target OS '{}'", declared.target_os))?;
    if !matches!(declared.target_arch.as_str(), "x86_64" | "aarch64" | "x86") {
        return Err(format!(
            "unsupported manifest target architecture '{}'",
            declared.target_arch
        ));
    }
    let file = library.strip_prefix(PAYLOAD_DIR).unwrap_or_default();
    if !valid_name(file) || !file.ends_with(suffix) {
        return Err(format!(
            "manifest library '{library}' is not payload/<file name>{suffix}"
        ));
    }
    Ok(())
}

/// Refuses a grant given twice, and one that is nothing without the accounts.
pub fn check_access(access: &[Access]) -> Result<(), String> {
    for (index, item) in access.iter().enumerate() {
        if access[..index].contains(item) {
            return Err(format!("duplicate access {item:?}"));
        }
        if matches!(item, Access::Labels | Access::Psbts) && !access.contains(&Access::Accounts) {
            return Err(format!("access {item:?} needs Accounts"));
        }
    }
    Ok(())
}

impl Manifest {
    /// Reads and checks the manifest of `archive`, before anything else is decoded, with
    /// its bytes.
    pub(crate) fn read(archive: &Archive) -> Result<(Self, Vec<u8>), String> {
        let entry = archive
            .entry(MANIFEST)
            .ok_or_else(|| format!("no {MANIFEST} at the bundle root"))?;
        let bytes = entry.decode(MAX_MANIFEST_BYTES)?;
        let manifest: Manifest =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid {MANIFEST}: {e}"))?;
        manifest.check()?;
        Ok((manifest, bytes))
    }

    /// What the library declares, nothing for a plugin that only translates the app.
    pub fn compatibility(&self) -> Option<&Compatibility> {
        match &self.entry {
            ManifestEntry::Native { compatibility, .. } => Some(compatibility),
            ManifestEntry::Translation {} => None,
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.format_version != FORMAT_VERSION {
            return Err(format!(
                "unsupported bundle format version {}, expected {FORMAT_VERSION}",
                self.format_version
            ));
        }
        if !valid_name(&self.id) {
            return Err(format!("invalid plugin id '{}'", self.id));
        }
        for (field, text) in [
            ("name", &self.name),
            ("version", &self.version),
            ("description", &self.description),
            ("author", &self.author),
        ] {
            check_text(field, text)?;
        }
        for capability in &self.capabilities {
            check_text("capability", capability)?;
        }
        check_unique("capability", &self.capabilities)?;
        check_access(&self.access).map_err(|e| format!("manifest {e}"))?;
        self.check_translations()?;
        self.check_app_translations()?;
        match &self.entry {
            ManifestEntry::Native {
                library,
                compatibility,
            } => check_compatibility(library, compatibility),
            ManifestEntry::Translation {} => {
                if self.app_translations.is_empty() {
                    return Err("a translation manifest declares no app_translations".into());
                }
                if !self.capabilities.is_empty() {
                    return Err("a translation manifest has no capabilities".into());
                }
                if !self.access.is_empty() {
                    return Err("a translation manifest has no access".into());
                }
                Ok(())
            }
        }
    }

    fn check_translations(&self) -> Result<(), String> {
        if self.translations.len() > MAX_TRANSLATIONS {
            return Err(format!(
                "more than {MAX_TRANSLATIONS} manifest translations"
            ));
        }
        for path in &self.translations {
            let locale = path
                .strip_prefix(CATALOG_DIR)
                .and_then(|name| name.strip_prefix(CATALOG_PREFIX))
                .and_then(|name| name.strip_suffix(CATALOG_SUFFIX))
                .unwrap_or_default();
            if !valid_name(locale) {
                return Err(format!(
                    "manifest translation '{path}' is not i18n/reckless_<locale>.lang"
                ));
            }
        }
        check_unique("translation", &self.translations)
    }

    fn check_app_translations(&self) -> Result<(), String> {
        if self.app_translations.len() > MAX_APP_TRANSLATIONS {
            return Err(format!(
                "more than {MAX_APP_TRANSLATIONS} manifest app translations"
            ));
        }
        let mut locales = Vec::new();
        for translation in &self.app_translations {
            if !valid_locale(&translation.locale) {
                return Err(format!(
                    "invalid app translation locale '{}'",
                    translation.locale
                ));
            }
            check_autonym(&translation.autonym)
                .map_err(|e| format!("autonym of '{}' {e}", translation.locale))?;
            locales.push(translation.locale.clone());
        }
        check_unique("app translation", &locales)
    }
}
