use bitcoin::{
    hashes::sha256,
    secp256k1::{Keypair, Message, Secp256k1},
    sighash::{Prevouts, SighashCache},
    TapSighashType,
};
use serde_json::{json, Value};

use crate::signature::{
    batch_digest, content_digest, Signatures, Signed, SignedFile, Statement, MAX_BATCH,
};

/// The key whose secret is `number`.
fn key(number: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = number;
    Keypair::from_seckey_slice(&Secp256k1::new(), &secret).expect("a valid secret key")
}

/// What a signing device answers for `statement`, when `pair` is the key of its Taproot output.
pub(crate) fn sign(statement: &Statement, pair: &Keypair) -> Signed {
    let key = pair.x_only_public_key().0;
    let sighash = SighashCache::new(statement.transaction())
        .taproot_key_spend_signature_hash(
            0,
            &Prevouts::All(&[Statement::coin(&key)]),
            TapSighashType::Default,
        )
        .expect("a key path sighash");
    Signed {
        key,
        signature: Secp256k1::signing_only()
            .sign_schnorr_no_aux_rand(&Message::from(sighash), pair),
        batch: Vec::new(),
    }
}

fn by_author(digest: &sha256::Hash, author: u8) -> Signatures {
    Signatures::by_author(digest, sign(&Statement::author(digest), &key(author)))
        .expect("the signature of the author")
}

fn review(signatures: &mut Signatures, digest: &sha256::Hash, reviewer: u8) -> Result<(), String> {
    let statement = Statement::review(digest, &signatures.author.key);
    signatures.review(digest, sign(&statement, &key(reviewer)))
}

fn digest() -> sha256::Hash {
    content_digest(vec![
        SignedFile::new("manifest.json", b"{}"),
        SignedFile::new("i18n/reckless_nl.lang", b"a => \"b\"\n"),
    ])
}

/// Made with another implementation of BIP340 and BIP341, from the tags and the layout alone.
#[test]
fn the_digest_and_the_signatures_are_those_of_another_implementation() {
    let digest = digest();
    assert_eq!(
        digest.to_string(),
        "50259551df2b3f50178ddc0080e348b173e280756309ee9d94e1de8c1468b44e"
    );
    let mut signatures = by_author(&digest, 1);
    review(&mut signatures, &digest, 2).expect("a first review");
    assert_eq!(
        serde_json::to_value(&signatures).expect("signatures are JSON"),
        json!({
            "author": {
                "key": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "signature": "ea1c90316fdcedffbf721d7bea0627a82ccab906634b308f066c781a37a6a1d3\
                              0ac1f6cf01cce1ed748daf7537708406dd436e4f5a025bc1e28fef9e186dcdc6",
            },
            "reviews": [{
                "key": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                "signature": "366fa72356e1d5fb3e629b9ad124352b1ce62485085094abe2851c62d2d48e64\
                              a04de1443e9d56e58fdbe584a41ddf2ba22f4d8cf08bfba62ee339d222c021e8",
            }],
        })
    );
    assert_eq!(signatures.check(&digest), Ok(()));
    assert_eq!(
        Statement::author(&digest).address().to_string(),
        "bc1q2jgwz0z78n0tttax7xgh60tppxp935ndfsfagxr5f84gwhwmh5lqaw6qwe"
    );
    assert_eq!(
        Statement::review(&digest, &signatures.author.key)
            .address()
            .to_string(),
        "bc1qykcucq3tdqh7vs8yrys73m3c55yut2yr3dgappaagk7zfmy7artqcr4daz"
    );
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
    let mut signatures = by_author(&digest, 1);
    review(&mut signatures, &digest, 2).expect("a first review");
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
        refused(&|s| s.author = by_author(&digest, 3).author).contains("does not match the bundle"),
        "a reviewed bundle cannot be given another author"
    );
    assert_eq!(
        refused(&|s| s.author.key = key(3).x_only_public_key().0),
        author_error
    );
    assert!(refused(&|s| s.reviews.push(s.reviews[0].clone())).contains("two reviews of the key"));
    assert_eq!(
        review(&mut signatures.clone(), &digest, 2),
        Err("this key reviewed the bundle already".into())
    );
    assert_eq!(
        Signatures::by_author(&other, signatures.author.clone()),
        Err(author_error.into()),
        "the signature of another bundle does not sign this one"
    );
    let of_another = Statement::review(&digest, &key(3).x_only_public_key().0);
    assert_eq!(
        signatures
            .clone()
            .review(&digest, sign(&of_another, &key(4))),
        Err("the review does not match the bundle".into()),
        "a review names the author"
    );
}

#[test]
fn one_signature_covers_each_bundle_of_a_batch() {
    let build = |content: &[u8]| content_digest(vec![SignedFile::new("manifest.json", content)]);
    let digests = [build(b"linux"), build(b"macos"), build(b"windows")];
    let named = batch_digest(&digests).expect("the digest of the batch");
    let [linux, macos, windows] = digests;
    assert_eq!(
        batch_digest(&[windows, linux, macos]),
        Ok(named),
        "in any order"
    );
    assert_eq!(batch_digest(&[linux]), Ok(linux), "a bundle alone");

    let signed = |statement: Statement, number: u8, digests: &[sha256::Hash]| {
        let Signed { key, signature, .. } = sign(&statement, &key(number));
        Signed::new(key, signature, digests).expect("a batch")
    };
    let author = signed(Statement::author(&named), 1, &digests);
    let review = signed(Statement::review(&named, &author.key), 2, &digests);
    for digest in &digests {
        let mut signatures =
            Signatures::by_author(digest, author.clone()).expect("a bundle of the batch");
        assert_eq!(signatures.review(digest, review.clone()), Ok(()));
        let text = serde_json::to_string(&signatures).expect("signatures are JSON");
        let read: Signatures = serde_json::from_str(&text).expect("the signatures open");
        assert_eq!(read.check(digest), Ok(()));
    }

    let error = "the author's signature does not match the bundle";
    let refused = |digest: &sha256::Hash, batch: Vec<sha256::Hash>, what: &str| {
        let edited = Signed {
            batch,
            ..author.clone()
        };
        assert_eq!(
            Signatures::by_author(digest, edited),
            Err(error.into()),
            "{what}"
        );
    };
    let other = build(b"another");
    refused(&other, author.batch.clone(), "a bundle out of the batch");
    let mut more = [author.batch.clone(), vec![other]].concat();
    more.sort();
    refused(&other, more, "a bundle added to the batch");
    refused(&linux, author.batch[..2].to_vec(), "one taken out");
    refused(&linux, Vec::new(), "the batch left out");
    let reversed = author.batch.iter().rev().copied().collect();
    refused(&linux, reversed, "another order");

    assert_eq!(
        batch_digest(&[linux, linux]),
        Err("the same bundle twice".into())
    );
    let too_many: Vec<_> = (0..=MAX_BATCH).map(|i| build(&[i as u8])).collect();
    let error = "one signature covers 1 to 8 bundles";
    assert_eq!(batch_digest(&too_many), Err(error.into()));
    assert_eq!(batch_digest(&[]), Err(error.into()));
}

#[test]
fn the_signatures_file_is_strict() {
    let signatures = by_author(&digest(), 1);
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
