use bitcoin::{
    hashes::sha256,
    secp256k1::{Keypair, Secp256k1},
};
use serde_json::{json, Value};

use crate::signature::{content_digest, Signatures, SignedFile};

/// The key whose secret is `number`.
fn key(number: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = number;
    Keypair::from_seckey_slice(&Secp256k1::new(), &secret).expect("a valid secret key")
}

fn digest() -> sha256::Hash {
    content_digest(vec![
        SignedFile::new("manifest.json", b"{}"),
        SignedFile::new("i18n/reckless_nl.lang", b"a => \"b\"\n"),
    ])
}

/// Made with another implementation of BIP340, from the tags and the layout alone.
#[test]
fn the_digest_and_the_signatures_are_those_of_another_implementation() {
    let digest = digest();
    assert_eq!(
        digest.to_string(),
        "50259551df2b3f50178ddc0080e348b173e280756309ee9d94e1de8c1468b44e"
    );
    let mut signatures = Signatures::by_author(&digest, &key(1));
    signatures.review(&digest, &key(2)).expect("a first review");
    assert_eq!(
        serde_json::to_value(&signatures).expect("signatures are JSON"),
        json!({
            "author": {
                "key": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "signature": "be007d7843418af216adcf33546b0a8a197a55b65f58be290ce183e58d34471a\
                              ed22119a0def2458e6191c84c877e1df231d543b9d97b385afa207c993a3abcd",
            },
            "reviews": [{
                "key": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                "signature": "748f4cccde230118d69fb986029a9803d6586db3b970216c41e1729f9b2f2b45\
                              ec4ae2690ed8b0490815257b7cf15faa8eb8d8b31203853ed9306372902da40e",
            }],
        })
    );
    assert_eq!(signatures.check(&digest), Ok(()));
}

#[test]
fn the_digest_holds_every_path_and_content_in_any_order() {
    let file = SignedFile::new;
    let known = digest();
    let reordered = content_digest(vec![
        file("i18n/reckless_nl.lang", b"a => \"b\"\n"),
        file("manifest.json", b"{}"),
    ]);
    assert_eq!(reordered, known, "the order in the archive says nothing");
    for (files, what) in [
        (vec![file("manifest.json", b"{}")], "a file left out"),
        (
            vec![
                file("manifest.json", b"{ }"),
                file("i18n/reckless_nl.lang", b"a => \"b\"\n"),
            ],
            "another content",
        ),
        (
            vec![
                file("manifest.json", b"{}"),
                file("i18n/reckless_fr.lang", b"a => \"b\"\n"),
            ],
            "another path",
        ),
    ] {
        assert_ne!(content_digest(files), known, "{what} is another build");
    }
}

#[test]
fn a_signature_that_is_not_the_bundles_is_refused() {
    let digest = digest();
    let other = content_digest(vec![SignedFile::new("manifest.json", b"{}")]);
    let mut signatures = Signatures::by_author(&digest, &key(1));
    signatures.review(&digest, &key(2)).expect("a first review");
    let author_error = "the author's signature does not match the bundle";
    assert_eq!(signatures.check(&other), Err(author_error.into()));
    let refused = |edit: &dyn Fn(&mut Signatures)| {
        let mut edited = signatures.clone();
        edit(&mut edited);
        edited.check(&digest).expect_err("edited signatures")
    };

    assert_eq!(
        refused(&|s| s.author = s.reviews[0].clone()),
        author_error,
        "a review is not an author's signature"
    );
    assert!(
        refused(&|s| s.reviews[0] = s.author.clone()).contains("does not match the bundle"),
        "an author's signature is not a review"
    );
    assert!(
        refused(&|s| s.author = Signatures::by_author(&digest, &key(3)).author)
            .contains("does not match the bundle"),
        "a reviewed bundle cannot be given another author"
    );
    assert_eq!(
        refused(&|s| s.author.key = key(3).x_only_public_key().0),
        author_error
    );
    assert!(refused(&|s| s.reviews.push(s.reviews[0].clone())).contains("two reviews of the key"));
    assert_eq!(
        signatures.clone().review(&digest, &key(2)),
        Err("this key reviewed the bundle already".into())
    );
}

#[test]
fn the_signatures_file_is_strict() {
    let signatures = Signatures::by_author(&digest(), &key(1));
    let valid = serde_json::to_value(&signatures).expect("signatures are JSON");
    let parse =
        |value: Value| serde_json::from_value::<Signatures>(value).map_err(|e| e.to_string());
    assert_eq!(parse(valid.clone()), Ok(signatures));
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut edited = valid.clone();
        edit(&mut edited);
        parse(edited).expect_err("an edited file")
    };
    assert!(refused(&|v| v["note"] = json!("x")).contains("unknown field `note`"));
    assert!(refused(&|v| v["author"]["name"] = json!("x")).contains("unknown field `name`"));
    assert!(refused(&|v| {
        v.as_object_mut().expect("an object").remove("reviews");
    })
    .contains("missing field `reviews`"));
    refused(&|v| v["author"]["key"] = json!("00".repeat(32)));
    refused(&|v| v["author"]["signature"] = json!("00"));
}
