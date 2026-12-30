//! The catalogs a plugin ships are parsed and checked before any widget shows them.

use std::{fs, path::Path};

use reckless::lang_catalog::{
    check_app_catalog, check_autonym, check_plain, load_app_catalog, parse, valid_locale,
};

#[test]
fn a_catalog_gives_its_translations_by_id() {
    let messages = parse(
        "# comment\n\
         \n\
         one => \"One\" => \"Een\"\n\
         only => \"Only\"\n\
         pending => \"Pending\" => \"NONE\"\n\
         long-entry\n\
         => \"A \\\"long\\\" one\"\n\
         => \"Een \\\"lange\\\"\\nregel\";;\n",
    )
    .expect("a well formed catalog");
    let found: Vec<_> = messages
        .iter()
        .map(|(id, text)| (id.as_str(), text.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("long-entry", "Een \"lange\"\nregel"),
            ("one", "Een"),
            ("only", "Only"),
        ],
        "the last value of each entry, unescaped, the untranslated entry left out"
    );
}

#[test]
fn a_malformed_catalog_is_refused() {
    for (text, fragment) in [
        ("one => \"One\n", "line 1: invalid catalog entry"),
        ("one => One\n", "line 1: invalid catalog entry"),
        ("=> \"One\"\n", "line 1: invalid catalog entry"),
        ("One => \"One\"\n", "line 1: invalid catalog entry"),
        ("other.one => \"One\"\n", "line 1: invalid catalog entry"),
        (
            "one => \"One\" => \"Een\" => \"Un\"\n",
            "line 1: invalid catalog entry",
        ),
        ("one\n;;\n", "line 2: invalid catalog entry"),
        ("one\n=> \"One\"\n", "unterminated catalog entry 'one'"),
        (
            "one => \"One\"\none => \"Een\"\n",
            "duplicate catalog entry 'one'",
        ),
    ] {
        assert_eq!(
            parse(text).expect_err(text),
            fragment,
            "the refusal of {text:?}"
        );
    }
}

#[test]
fn only_plain_text_reaches_a_widget() {
    for text in ["Een regel", "Twee\nregels", "«Citaat» 100 %"] {
        assert_eq!(check_plain(text), Ok(()), "{text:?} is plain text");
    }
    for (text, reason) in [
        ("  ", "is empty"),
        ("<a href='x'>klik</a>", "holds markup"),
        ("1 > 0", "holds markup"),
        ("&lt;b", "holds markup"),
        ("een\ttab", "holds a control character"),
        ("\u{202E}neerts", "holds a control character"),
        ("\u{2066}x", "holds a control character"),
    ] {
        assert_eq!(check_plain(text), Err(reason.into()), "{text:?} is refused");
    }
    assert_eq!(
        check_plain(&"a".repeat(4097)),
        Err("is over 4096 bytes".into()),
        "an oversized text is refused"
    );
}

#[test]
fn a_locale_is_named_as_qt_names_it() {
    for locale in ["nl", "fil", "pt_BR", "zh_Hant", "zh_Hant_TW", "es_419"] {
        assert!(valid_locale(locale), "{locale} is a locale");
    }
    for locale in [
        "", "n", "NL", "nl_", "nl-BE", "nl_be", "nl_BE_x", "pt_BRA", "../x", "é", "a_é",
    ] {
        assert!(!valid_locale(locale), "{locale:?} is not a locale");
    }
}

/// Every language the app ships obeys the rules a plugin's does, so a plugin can start
/// from any of its catalogs.
#[test]
fn the_built_in_catalogs_pass_the_checks_of_a_plugin() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../i18n");
    for locale in ["en", "de", "es", "fr", "it", "pt"] {
        let text = fs::read_to_string(dir.join(format!("reckless_{locale}.lang")))
            .expect("read a built-in catalog");
        assert_eq!(check_app_catalog(&text), Ok(()), "the {locale} catalog");
        let autonym = parse(&text)
            .expect("a well formed catalog")
            .remove("language-name");
        assert_eq!(
            autonym.as_deref().map(check_autonym),
            Some(Ok(())),
            "the {locale} catalog names its language"
        );
    }
}

/// The app may have changed a text since the catalog was admitted.
#[test]
fn a_loaded_app_catalog_drops_only_the_entries_that_no_longer_fit() {
    let entries = load_app_catalog(
        "common-yes => \"Ja\"\n\
         status-connected-electrum => \"Verbonden\"\n\
         gone-entry => \"Weg\"\n",
    );
    assert_eq!(
        entries.into_iter().collect::<Vec<_>>(),
        [("common-yes".to_string(), "Ja".to_string())]
    );
    assert!(load_app_catalog("not a catalog =>").is_empty());
}
