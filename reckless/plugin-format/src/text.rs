//! The checks of the texts a plugin gives, before any widget shows them.

const MAX_TEXT_BYTES: usize = 4096;
const MAX_AUTONYM_CHARS: usize = 40;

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

/// A locale as Qt names it: a language, a script and a region, `nl`, `pt_BR`,
/// `zh_Hant_TW`.
pub fn valid_locale(locale: &str) -> bool {
    let all = |part: &str, length: usize, of: fn(&char) -> bool| {
        part.len() == length && part.chars().all(|c| of(&c))
    };
    let is_language = |part: &str| {
        all(part, 2, char::is_ascii_lowercase) || all(part, 3, char::is_ascii_lowercase)
    };
    let is_script = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_uppercase())
            && part
                .get(1..)
                .is_some_and(|rest| all(rest, 3, char::is_ascii_lowercase))
    };
    let is_region =
        |part: &str| all(part, 2, char::is_ascii_uppercase) || all(part, 3, char::is_ascii_digit);
    match locale.split('_').collect::<Vec<_>>().as_slice() {
        [language] => is_language(language),
        [language, part] => is_language(language) && (is_script(part) || is_region(part)),
        [language, script, region] => {
            is_language(language) && is_script(script) && is_region(region)
        }
        _ => false,
    }
}

/// A language's own name, for one line of the language selector.
pub fn check_autonym(autonym: &str) -> Result<(), String> {
    check_plain(autonym)?;
    if autonym.trim() != autonym || autonym.contains('\n') {
        return Err("is not one trimmed line".into());
    }
    if autonym.chars().count() > MAX_AUTONYM_CHARS {
        return Err(format!("is over {MAX_AUTONYM_CHARS} characters"));
    }
    Ok(())
}
