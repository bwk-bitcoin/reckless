//! The plugin repo: one folder per plugin under `plugins/`, one file per version in it.

use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use bitcoin::hashes::{sha256, Hash};
use serde::{de::DeserializeOwned, Serialize};

use crate::{
    bundle::{Contents, MAX_ARCHIVE_BYTES},
    index::{
        check_url, compare_versions, About, Category, File, Index, Plugin, Release, ReleaseDetails,
    },
    manifest::Access,
    trusted::trusted_keys,
};

const PLUGINS: &str = "plugins";
const ABOUT: &str = "plugin.toml";
const DESCRIPTION: &str = "description.md";
const RELEASE_SUFFIX: &str = ".toml";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

fn at(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

fn read_toml<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(at(path))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_toml<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = toml::to_string_pretty(value).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::write(path, text).map_err(at(path))
}

/// The names in the folder `path`, sorted, without the hidden ones.
fn names(path: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path).map_err(at(path))? {
        let name = entry.map_err(at(path))?.file_name();
        let name = name
            .into_string()
            .map_err(|name| format!("{}: the name {name:?}", path.display()))?;
        if !name.starts_with('.') {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

fn read_plugin(folder: &Path, id: &str) -> Result<Plugin, String> {
    let mut versions = Vec::new();
    let mut description = String::new();
    for name in names(folder)? {
        let path = folder.join(&name);
        if name == DESCRIPTION {
            description = fs::read_to_string(&path).map_err(at(&path))?;
        } else if name != ABOUT {
            let version = name
                .strip_suffix(RELEASE_SUFFIX)
                .ok_or_else(|| format!("{}: not a file of the repo", path.display()))?;
            versions.push(Release {
                version: version.to_string(),
                details: read_toml(&path)?,
            });
        }
    }
    versions.sort_by(|a, b| compare_versions(&b.version, &a.version));
    Ok(Plugin {
        id: id.to_string(),
        about: read_toml(&folder.join(ABOUT))?,
        description: description.trim().to_string(),
        versions,
    })
}

/// Reads and checks the repo in the folder `root`, but for the bundles. A plugin with no
/// version yet is left out.
pub fn read(root: &Path) -> Result<Index, String> {
    let folder = root.join(PLUGINS);
    let mut plugins = Vec::new();
    for id in names(&folder)? {
        let plugin = read_plugin(&folder.join(&id), &id)?;
        if !plugin.versions.is_empty() {
            plugins.push(plugin);
        }
    }
    let index = Index { plugins };
    index.check(false)?;
    Ok(index)
}

/// The file an entry of the repo holds for the bundle `bytes`.
fn describe(bytes: &[u8], contents: &Contents, url: &str) -> Result<File, String> {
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

/// What `capabilities` and `contents` make of a new plugin, to correct by hand.
fn category(contents: &Contents) -> Category {
    let has = |name: &str| contents.manifest.capabilities.iter().any(|c| c == name);
    if contents.library_name.is_empty() {
        Category::Translation
    } else if has("account") {
        Category::Account
    } else if has("blockchain") {
        Category::Chain
    } else if has("feed") {
        Category::Feed
    } else if has("signer") {
        Category::Signer
    } else if has("theme") {
        Category::Theme
    } else {
        Category::Tool
    }
}

/// Adds the bundle `bytes`, to be downloaded from `url`, to the repo in the folder `root`.
/// It replaces the one of the same version and platform. Answers the file written.
pub fn add(root: &Path, bytes: &[u8], url: &str) -> Result<PathBuf, String> {
    check_url(url, false)?;
    let contents = Contents::read(bytes, None)?;
    let manifest = &contents.manifest;
    let file = describe(bytes, &contents, url)?;
    let author_key = match &contents.signatures {
        Some(signatures) => signatures.author.key,
        None => return Err("the bundle is not signed by its author".into()),
    };
    let folder = root.join(PLUGINS).join(&manifest.id);
    fs::create_dir_all(&folder).map_err(at(&folder))?;
    let about = folder.join(ABOUT);
    if !about.exists() {
        write_toml(
            &about,
            &About {
                name: manifest.name.clone(),
                summary: manifest.description.clone(),
                category: category(&contents),
                license: String::new(),
                repository: String::new(),
                author: manifest.author.clone(),
            },
        )?;
    }
    let path = folder.join(format!("{}{RELEASE_SUFFIX}", manifest.version));
    let mut details = if path.exists() {
        read_toml(&path)?
    } else {
        ReleaseDetails {
            author_key,
            access: manifest.access.clone(),
            changes: String::new(),
            files: Vec::new(),
        }
    };
    if details.author_key != author_key || details.access != manifest.access {
        return Err(format!(
            "{}: the bundles of a version have one author key and one access",
            path.display()
        ));
    }
    let platform = |file: &File| {
        file.target
            .as_ref()
            .map(|target| (target.target_os.clone(), target.target_arch.clone()))
    };
    details
        .files
        .retain(|other| platform(other) != platform(&file));
    details.files.push(file);
    write_toml(&path, &details)?;
    Ok(path)
}

fn download(file: &File) -> Result<Vec<u8>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(DOWNLOAD_TIMEOUT))
        .https_only(true)
        .build()
        .into();
    let failed = |e: ureq::Error| format!("{}: {e}", file.url);
    let mut response = agent.get(&file.url).call().map_err(failed)?;
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", file.url))?;
    Ok(bytes)
}

/// Checks that the bundle `bytes` is what the repo says of it.
pub fn check_bundle(
    plugin: &Plugin,
    release: &Release,
    file: &File,
    bytes: &[u8],
) -> Result<(), String> {
    if sha256::Hash::hash(bytes) != file.sha256 {
        return Err(format!("{}: its SHA-256 is another one", file.url));
    }
    let contents = Contents::read(bytes, None).map_err(|e| format!("{}: {e}", file.url))?;
    let manifest = &contents.manifest;
    for (field, found, listed) in [
        ("id", &manifest.id, &plugin.id),
        ("name", &manifest.name, &plugin.about.name),
        ("author", &manifest.author, &plugin.about.author),
        ("version", &manifest.version, &release.version),
    ] {
        if found != listed {
            return Err(format!(
                "{}: its {field} is '{found}', listed as '{listed}'",
                file.url
            ));
        }
    }
    let author_key = contents.signatures.as_ref().map(|s| s.author.key);
    if author_key != Some(release.details.author_key) {
        return Err(format!("{}: signed by another author key", file.url));
    }
    if manifest.access != release.details.access {
        return Err(format!("{}: its access is listed otherwise", file.url));
    }
    if describe(bytes, &contents, &file.url)? != *file {
        return Err(format!("{}: the repo describes another bundle", file.url));
    }
    Ok(())
}

fn access_list(access: &[Access]) -> String {
    if access.is_empty() {
        return "none".into();
    }
    let names: Vec<_> = access.iter().map(|item| format!("{item:?}")).collect();
    names.join(", ")
}

/// What to look at in a release, for the one who merges it, as Markdown lines.
fn report_release(plugin: &Plugin, release: &Release, before: Option<&Release>) -> Vec<String> {
    let details = &release.details;
    let mut lines = vec![format!("### {} {}", plugin.id, release.version)];
    for file in &details.files {
        let platform = file.target.as_ref().map_or("any platform".into(), |t| {
            format!("{} {}, {}", t.target_os, t.target_arch, t.iid)
        });
        let reviewed = if file.is_reviewed() {
            "reviewed"
        } else {
            "**not reviewed**"
        };
        lines.push(format!("- {platform}: {reviewed}, {}", file.url));
    }
    lines.push(format!("- access: {}", access_list(&details.access)));
    let Some(before) = before.map(|before| &before.details) else {
        lines.push(format!(
            "- **new plugin**, author key {}",
            details.author_key
        ));
        return lines;
    };
    let missing = |from: &[Access], other: &[Access]| {
        let items: Vec<_> = from
            .iter()
            .filter(|i| !other.contains(i))
            .copied()
            .collect();
        access_list(&items)
    };
    if before.access != details.access {
        lines.push(format!(
            "- **access changed**: added {}, removed {}",
            missing(&details.access, &before.access),
            missing(&before.access, &details.access)
        ));
    }
    if before.author_key != details.author_key {
        lines.push(format!(
            "- **author key changed**: {} before, {} now",
            before.author_key, details.author_key
        ));
    }
    lines
}

/// Checks the bundles of `index` that `base` does not have, downloaded, and answers what
/// to look at, as Markdown.
pub fn check_changes(index: &Index, base: &Index) -> Result<String, String> {
    let before: BTreeMap<_, _> = base.plugins.iter().map(|p| (p.id.as_str(), p)).collect();
    let mut lines = Vec::new();
    for plugin in &index.plugins {
        let known = before.get(plugin.id.as_str());
        if known.is_some_and(|known| known.about != plugin.about) {
            lines.push(format!("### {}: its description changed", plugin.id));
        }
        for release in &plugin.versions {
            let same = known.and_then(|known| {
                known
                    .versions
                    .iter()
                    .find(|other| other.version == release.version)
            });
            if same == Some(release) {
                continue;
            }
            for file in &release.details.files {
                check_bundle(plugin, release, file, &download(file)?)?;
            }
            let newest = known.and_then(|known| known.versions.first());
            lines.extend(report_release(plugin, release, same.or(newest)));
        }
    }
    for plugin in &base.plugins {
        let left = index.plugins.iter().find(|other| other.id == plugin.id);
        for release in &plugin.versions {
            let listed = left.is_some_and(|left| {
                left.versions
                    .iter()
                    .any(|other| other.version == release.version)
            });
            if !listed {
                lines.push(format!("### {} {}: removed", plugin.id, release.version));
            }
        }
    }
    if trusted_keys().is_empty() {
        lines.push("This `reckless-plugin` has no trusted key: nothing is reviewed.".into());
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests;
