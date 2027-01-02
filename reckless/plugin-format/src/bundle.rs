//! A whole bundle, read in memory and checked. Nothing is extracted to disk or run.

use std::{fs, io::Read, path::Path};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use bitcoin::hashes::sha256;

use crate::{
    admission::{self, Compatibility, MAX_LIBRARY_BYTES},
    archive::{self, Archive},
    manifest::{
        Manifest, ManifestEntry, CATALOG_DIR, MANIFEST, MAX_APP_TRANSLATIONS, MAX_TRANSLATIONS,
        PAYLOAD_DIR,
    },
    signature::{content_digest, Signatures, SignedFile, MAX_SIGNATURES_BYTES, SIGNATURES},
};

const MAX_CATALOG_BYTES: usize = 1024 * 1024;
/// The manifest, the signatures and the library, besides the catalogs.
const MAX_ENTRIES: usize = 3 + MAX_TRANSLATIONS + MAX_APP_TRANSLATIONS;
/// The library plus room for the rest.
const MAX_DECODED_BYTES: u64 = MAX_LIBRARY_BYTES as u64 + 16 * 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: u64 = MAX_DECODED_BYTES;

/// A checked bundle.
#[derive(Debug, Clone)]
pub struct Contents {
    pub manifest: Manifest,
    /// Empty, as the library, for a plugin that only translates the app.
    pub library_name: String,
    pub library: Vec<u8>,
    /// The plugin's own catalogs, by file name.
    pub catalogs: Vec<(String, String)>,
    /// The catalogs of the app, one per entry of `app_translations`, in its order.
    pub app_catalogs: Vec<String>,
    /// Identifies the build, whoever signed it.
    pub digest: sha256::Hash,
    /// All valid for `digest`, nothing for an unsigned bundle.
    pub signatures: Option<Signatures>,
}

/// Decodes the entries of an archive, each noted for the digest.
struct Decoder<'a> {
    archive: &'a Archive<'a>,
    files: Vec<SignedFile>,
}

impl Decoder<'_> {
    fn decode(&mut self, path: &str, limit: usize) -> Result<Vec<u8>, String> {
        let data = self.archive.decode(path, limit)?;
        self.files.push(SignedFile::new(path, &data));
        Ok(data)
    }

    fn catalog(&mut self, path: &str) -> Result<String, String> {
        String::from_utf8(self.decode(path, MAX_CATALOG_BYTES)?)
            .map_err(|_| format!("'{path}' is not UTF-8 text"))
    }
}

fn parse(bytes: &[u8]) -> Result<Archive<'_>, String> {
    let archive = Archive::parse(bytes, MAX_ENTRIES)?;
    let declared: u64 = archive.entries.iter().map(|entry| entry.size).sum();
    if declared > MAX_DECODED_BYTES {
        return Err(format!(
            "bundle declares {declared} decoded bytes, over its {MAX_DECODED_BYTES} byte limit"
        ));
    }
    Ok(archive)
}

/// Refuses any archive entry besides the manifest, the signatures and the entries the
/// manifest declares.
fn check_undeclared(manifest: &Manifest, archive: &Archive) -> Result<(), String> {
    let library = match &manifest.entry {
        ManifestEntry::Native { library, .. } => Some(library.as_str()),
        ManifestEntry::Translation {} => None,
    };
    let app_catalogs: Vec<_> = manifest
        .app_translations
        .iter()
        .map(|translation| translation.path())
        .collect();
    for entry in &archive.entries {
        let declared = entry.name == MANIFEST
            || entry.name == SIGNATURES
            || Some(entry.name) == library
            || app_catalogs.iter().any(|path| path == entry.name)
            || manifest.translations.iter().any(|path| path == entry.name);
        if !declared {
            return Err(format!("undeclared bundle entry '{}'", entry.name));
        }
    }
    Ok(())
}

impl Contents {
    /// Reads the bundle `bytes`: its library must be what the manifest declares and run on
    /// `host`, on whatever host the manifest declares when none is given.
    pub fn read(bytes: &[u8], host: Option<&Compatibility>) -> Result<Self, String> {
        let archive = parse(bytes)?;
        let (manifest, manifest_bytes) = Manifest::read(&archive)?;
        check_undeclared(&manifest, &archive)?;
        let mut decoder = Decoder {
            archive: &archive,
            files: vec![SignedFile::new(MANIFEST, &manifest_bytes)],
        };
        let (library_name, library) = match &manifest.entry {
            ManifestEntry::Native { library, .. } => (
                library.trim_start_matches(PAYLOAD_DIR).to_string(),
                decoder.decode(library, MAX_LIBRARY_BYTES)?,
            ),
            ManifestEntry::Translation {} => (String::new(), Vec::new()),
        };
        let mut catalogs = Vec::new();
        for path in &manifest.translations {
            let name = path.trim_start_matches(CATALOG_DIR).to_string();
            catalogs.push((name, decoder.catalog(path)?));
        }
        let mut app_catalogs = Vec::new();
        for translation in &manifest.app_translations {
            app_catalogs.push(decoder.catalog(&translation.path())?);
        }
        let digest = content_digest(decoder.files);
        let signatures = read_signatures(&archive, &digest)?;
        if let Some(declared) = manifest.compatibility() {
            admission::inspect(&library, host.unwrap_or(declared), Some(declared))?;
        }
        Ok(Contents {
            manifest,
            library_name,
            library,
            catalogs,
            app_catalogs,
            digest,
            signatures,
        })
    }
}

fn read_signatures(archive: &Archive, digest: &sha256::Hash) -> Result<Option<Signatures>, String> {
    let Some(entry) = archive.entry(SIGNATURES) else {
        return Ok(None);
    };
    let signatures: Signatures = serde_json::from_slice(&entry.decode(MAX_SIGNATURES_BYTES)?)
        .map_err(|e| format!("invalid {SIGNATURES}: {e}"))?;
    signatures.check(digest)?;
    Ok(Some(signatures))
}

/// The bundle `bytes` with `signatures` in place of any it has.
pub fn with_signatures(bytes: &[u8], signatures: &Signatures) -> Result<Vec<u8>, String> {
    let archive = parse(bytes)?;
    let mut files = Vec::new();
    for entry in &archive.entries {
        if entry.name != SIGNATURES {
            files.push((entry.name.to_string(), entry.decode(MAX_LIBRARY_BYTES)?));
        }
    }
    let text = serde_json::to_vec_pretty(signatures).map_err(|e| e.to_string())?;
    files.push((SIGNATURES.to_string(), text));
    archive::write(&files)
}

/// The bytes of the file at `path`, at most `MAX_ARCHIVE_BYTES`.
pub fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Opening a FIFO blocks until a writer comes: never wait, check the opened handle.
    #[cfg(unix)]
    options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    let file = options.open(path).map_err(at)?;
    let metadata = file.metadata().map_err(at)?;
    if !metadata.is_file() {
        return Err(format!("{} is not a plugin bundle file", path.display()));
    }
    let too_large = || {
        format!(
            "{} exceeds the {MAX_ARCHIVE_BYTES} byte bundle limit",
            path.display()
        )
    };
    if metadata.len() > MAX_ARCHIVE_BYTES {
        return Err(too_large());
    }
    // A file growing while read is still cut at the limit.
    let mut bytes = Vec::new();
    file.take(MAX_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(at)?;
    if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(too_large());
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) mod tests;
