//! The catalogs a plugin ships are parsed and checked before any widget shows them.

use reckless::lang_catalog::{check_plain, parse};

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
