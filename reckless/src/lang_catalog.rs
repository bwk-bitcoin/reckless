//! Translation catalogs, `id => "English" => "Translation"` (docs/I18N.md). One a
//! plugin ships is data the host never trusts: it is parsed and checked here.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

pub use reckless_plugin_format::text::{check_autonym, check_plain, valid_locale};

/// A translation still to write: the entry falls back to English.
const UNTRANSLATED: &str = "NONE";
const ARROW: &str = "=>";
const BLOCK_END: &str = ";;";
/// The entry naming the language of a built-in catalog: a plugin's is in its manifest.
const LANGUAGE_NAME_ID: &str = "language-name";

/// The app's own texts, which every app catalog translates.
static ENGLISH: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    parse(include_str!("../../i18n/reckless_en.lang")).expect("the English catalog is well formed")
});

/// Lowercase ASCII letters, digits and hyphens: never a dot, which prefixes the
/// entries of a plugin's own catalogs.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Reads one quoted text from the start of `rest`. Answers it with what follows.
fn quoted(rest: &str) -> Option<(String, &str)> {
    let mut text = String::new();
    let body = rest.strip_prefix('"')?;
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((text, &body[at + 1..])),
            '\\' => match chars.next()?.1 {
                'n' => text.push('\n'),
                't' => text.push('\t'),
                other => text.push(other),
            },
            _ => text.push(c),
        }
    }
    None
}

/// Reads the `=> "text"` values of `line` into `values`. Answers whether `;;` ends them.
fn read_values(line: &str, values: &mut Vec<String>) -> Option<bool> {
    let mut rest = line.trim();
    while !rest.is_empty() {
        if rest == BLOCK_END {
            return Some(true);
        }
        let (text, after) = quoted(rest.strip_prefix(ARROW)?.trim_start())?;
        values.push(text);
        rest = after.trim_start();
    }
    Some(false)
}

/// The translations of the catalog `text` by id, the untranslated ones left out.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut messages = BTreeMap::new();
    let mut block: Option<(String, Vec<String>)> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = || format!("line {}: invalid catalog entry", index + 1);
        let (id, values, ended) = match (block.take(), line.find(ARROW)) {
            (Some((id, mut values)), Some(0)) => {
                let ended = read_values(line, &mut values).ok_or_else(invalid)?;
                (id, values, ended)
            }
            (None, Some(at)) if at > 0 => {
                let mut values = Vec::new();
                read_values(&line[at..], &mut values).ok_or_else(invalid)?;
                (line[..at].trim_end().to_string(), values, true)
            }
            (None, None) => (line.to_string(), Vec::new(), false),
            _ => return Err(invalid()),
        };
        if !valid_id(&id) {
            return Err(invalid());
        }
        if !ended {
            block = Some((id, values));
            continue;
        }
        // The English source, when there are two, then the translation.
        let translation = match values.as_slice() {
            [translation] | [_, translation] => translation.clone(),
            _ => return Err(invalid()),
        };
        if messages.contains_key(&id) {
            return Err(format!("duplicate catalog entry '{id}'"));
        }
        messages.insert(id, translation);
    }
    if let Some((id, _)) = block {
        return Err(format!("unterminated catalog entry '{id}'"));
    }
    messages.retain(|_, translation| translation != UNTRANSLATED);
    Ok(messages)
}

/// The values Qt replaces in `text`: `%1` to `%99`, `%L1` to `%L99` and `%n`.
fn placeholders(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for tail in text.split('%').skip(1) {
        let localized = tail.starts_with('L');
        let digits: String = tail[usize::from(localized)..]
            .chars()
            .take(2)
            .take_while(char::is_ascii_digit)
            .collect();
        if !digits.is_empty() {
            let marker = if localized { "%L" } else { "%" };
            found.insert(format!("{marker}{digits}"));
        } else if tail.starts_with('n') {
            found.insert("%n".into());
        }
    }
    found
}

/// The web addresses in `text`.
fn links(text: &str) -> BTreeSet<&str> {
    text.split_whitespace()
        .filter(|word| word.contains("://") || word.contains("www."))
        .collect()
}

/// Refuses a translation the app could not show in place of `english`.
fn check_translation(english: &str, translation: &str) -> Result<(), String> {
    check_plain(translation)?;
    if translation.contains('\n') && !english.contains('\n') {
        return Err("holds a line break the English text does not".into());
    }
    if placeholders(translation) != placeholders(english) {
        return Err("does not hold the placeholders of the English text".into());
    }
    if !links(translation).is_subset(&links(english)) {
        return Err("holds a link the English text does not".into());
    }
    Ok(())
}

/// The entries of the app catalog `text` this version of the app has, and why each
/// other one is refused, by id. An id the app does not have, or no longer has, is
/// ignored: the catalog may be for another version.
fn app_entries(text: &str) -> Result<(BTreeMap<String, String>, Vec<String>), String> {
    let mut entries = BTreeMap::new();
    let mut refused = Vec::new();
    for (id, translation) in parse(text)? {
        let Some(english) = ENGLISH.get(&id).filter(|_| id != LANGUAGE_NAME_ID) else {
            continue;
        };
        match check_translation(english, &translation) {
            Ok(()) => {
                entries.insert(id, translation);
            }
            Err(reason) => refused.push(format!("entry '{id}' {reason}")),
        }
    }
    Ok((entries, refused))
}

/// Refuses the app catalog `text` for its first entry the app could not show.
pub fn check_app_catalog(text: &str) -> Result<(), String> {
    let (entries, refused) = app_entries(text)?;
    if let Some(reason) = refused.into_iter().next() {
        return Err(reason);
    }
    if entries.is_empty() {
        return Err("translates no text of the app".into());
    }
    Ok(())
}

/// The entries of the installed app catalog `text`. The English text may have changed
/// since it was admitted: an entry that no longer fits falls back to English.
pub fn load_app_catalog(text: &str) -> BTreeMap<String, String> {
    match app_entries(text) {
        Ok((entries, refused)) => {
            for reason in refused {
                log::warn!("app catalog: {reason}");
            }
            entries
        }
        Err(e) => {
            log::error!("app catalog: {e}");
            BTreeMap::new()
        }
    }
}
