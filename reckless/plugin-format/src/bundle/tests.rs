use bitcoin::secp256k1::{Keypair, Secp256k1};
use serde_json::json;

use crate::{
    archive,
    bundle::{with_signatures, Contents},
    signature::{tests::sign, Signatures, Statement},
};

/// The key whose secret is `number`.
pub(crate) fn key(number: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = number;
    Keypair::from_seckey_slice(&Secp256k1::new(), &secret).expect("a valid secret key")
}

fn files(version: &str, text: &str) -> Vec<(String, Vec<u8>)> {
    let manifest = json!({
        "format_version": 1,
        "id": "dutch",
        "name": "Nederlands",
        "version": version,
        "description": "Dutch translation of Reckless",
        "author": "Reckless",
        "capabilities": [],
        "access": [],
        "entry": { "kind": "translation" },
        "translations": [],
        "app_translations": [{ "locale": "nl", "autonym": "Nederlands" }],
    });
    vec![
        ("manifest.json".into(), manifest.to_string().into_bytes()),
        ("i18n/app/reckless_nl.lang".into(), text.into()),
    ]
}

/// A plugin that only translates the app, not signed.
pub(crate) fn unsigned(version: &str) -> Vec<u8> {
    archive::write(&files(version, "common-yes => \"Ja\"\n")).expect("write the bundle")
}

/// The bundle `bytes` signed by the author `author`.
pub(crate) fn signed(bytes: &[u8], author: u8) -> Vec<u8> {
    let contents = Contents::read(bytes, None).expect("the bundle opens");
    with_signatures(
        bytes,
        &Signatures::by_author(
            &contents.digest,
            sign(&Statement::author(&contents.digest), &key(author)),
        )
        .expect("the signature of the author"),
    )
    .expect("sign the bundle")
}

/// The signed bundle `bytes` with a review of `reviewer`.
pub(crate) fn reviewed(bytes: &[u8], reviewer: u8) -> Vec<u8> {
    let contents = Contents::read(bytes, None).expect("the bundle opens");
    let mut signatures = contents.signatures.expect("a signed bundle");
    let statement = Statement::review(&contents.digest, &signatures.author.key);
    signatures
        .review(&contents.digest, sign(&statement, &key(reviewer)))
        .expect("a first review");
    with_signatures(bytes, &signatures).expect("sign the bundle")
}

#[test]
fn a_signature_changes_the_file_and_not_the_build() {
    let bundle = unsigned("1.0.0");
    let plain = Contents::read(&bundle, None).expect("the unsigned bundle opens");
    assert_eq!(plain.signatures, None);
    assert_eq!(plain.app_catalogs, ["common-yes => \"Ja\"\n"]);

    let by_author = signed(&bundle, 1);
    let contents = Contents::read(&by_author, None).expect("the signed bundle opens");
    assert_eq!(contents.digest, plain.digest);
    let signatures = contents.signatures.expect("it is signed");
    assert_eq!(signatures.author.key, key(1).x_only_public_key().0);
    assert!(signatures.reviews.is_empty());

    let by_both = reviewed(&by_author, 2);
    assert_ne!(by_both, by_author, "the review is in the file");
    let contents = Contents::read(&by_both, None).expect("the reviewed bundle opens");
    assert_eq!(contents.digest, plain.digest);
    assert_eq!(
        contents.signatures.expect("it is signed").reviewers(),
        [key(2).x_only_public_key().0]
    );
}

#[test]
fn a_changed_file_is_not_the_signed_bundle() {
    let bundle = signed(&unsigned("1.0.0"), 1);
    let signatures = Contents::read(&bundle, None)
        .expect("the signed bundle opens")
        .signatures
        .expect("it is signed");
    for (files, what) in [
        (files("1.0.1", "common-yes => \"Ja\"\n"), "the manifest"),
        (files("1.0.0", "common-yes => \"Nee\"\n"), "a catalog"),
    ] {
        let changed = archive::write(&files).expect("write the bundle");
        let moved = with_signatures(&changed, &signatures).expect("move the signatures");
        assert_eq!(
            Contents::read(&moved, None).expect_err(what),
            "the author's signature does not match the bundle",
            "{what} is signed"
        );
    }
}
