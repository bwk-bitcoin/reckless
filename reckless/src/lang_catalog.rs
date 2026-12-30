//! Translation catalogs, `id => "English" => "Translation"` (docs/I18N.md). One a
//! plugin ships is data the host never trusts: it is parsed and checked here.

use std::collections::BTreeMap;

/// A translation still to write: the entry falls back to English.
const UNTRANSLATED: &str = "NONE";
const ARROW: &str = "=>";
const BLOCK_END: &str = ";;";
const MAX_TEXT_BYTES: usize = 4096;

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

/// Overrides the reading direction of the text around it, or isolates from it.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Refuses what a widget could show as anything but plain text: Qt takes a text with a
/// tag or an entity for rich text.
pub fn check_plain(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("is empty".into());
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err(format!("is over {MAX_TEXT_BYTES} bytes"));
    }
    if text.contains(['<', '>', '&']) {
        return Err("holds markup".into());
    }
    if text
        .chars()
        .any(|c| (c.is_control() && c != '\n') || is_bidi_control(c))
    {
        return Err("holds a control character".into());
    }
    Ok(())
}
