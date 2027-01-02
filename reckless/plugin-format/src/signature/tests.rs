use bitcoin::{
    hashes::{sha256, Hash},
    secp256k1::{Keypair, Message, Secp256k1},
    sign_message::signed_msg_hash,
};
use serde_json::{json, Value};

use crate::signature::{author_text, content_digest, review_text, Signatures, Signed, SignedFile};

/// The key whose secret is `number`.
fn key(number: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = number;
    Keypair::from_seckey_slice(&Secp256k1::new(), &secret).expect("a valid secret key")
}

/// What a signing device that holds `pair` answers for `text`.
pub(crate) fn signed_text(text: &str, pair: &Keypair) -> Signed {
    let message = Message::from_digest(signed_msg_hash(text).to_byte_array());
    Signed {
        key: pair.public_key(),
        signature: Secp256k1::signing_only().sign_ecdsa(&message, &pair.secret_key()),
    }
}

fn by_author(digest: &sha256::Hash, author: u8) -> Signatures {
    Signatures::by_author(digest, signed_text(&author_text(digest), &key(author)))
        .expect("the signature of the author")
}

fn review(signatures: &mut Signatures, digest: &sha256::Hash, reviewer: u8) -> Result<(), String> {
    let text = review_text(digest, &signatures.author.key);
    signatures.review(digest, signed_text(&text, &key(reviewer)))
}

fn digest() -> sha256::Hash {
    content_digest(vec![
        SignedFile::new("manifest.json", b"{}"),
        SignedFile::new("i18n/reckless_nl.lang", b"a => \"b\"\n"),
    ])
}

/// Made with another implementation of ECDSA, from the texts and the layout alone.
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
                "key": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "signature": "3044022005e4d495ea41ea13b8e121cfc73cb030f172ed3ab6df3132ecc2c7d9a4f4a8d8\
                              02206bfd76cbcb24f1ace29684874aeaeeca0ca191738c8878c0ccda4855aaa936fe",
            },
            "reviews": [{
                "key": "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                "signature": "30440220161f73c2afb58a459ee2c47a62c7eff82dd4b59d7699fa5d4051477583350339\
                              02207d85779f5e5bffff04f40e4ae50634ef836715e4b8a9331b9f45691e5c47ded7",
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
        refused(&|s| s.author.key = key(3).public_key()),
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
    assert_eq!(
        signatures.clone().review(
            &digest,
            signed_text(&review_text(&digest, &key(3).public_key()), &key(4))
        ),
        Err("the review does not match the bundle".into()),
        "a review names the author"
    );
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

/// Coldcard takes 240 characters, and a Ledger shows only a hash of what is not plain ASCII.
#[test]
fn a_signing_device_shows_the_whole_text() {
    for text in [
        author_text(&digest()),
        review_text(&digest(), &key(1).public_key()),
    ] {
        assert!(text.len() <= 240, "{} characters: {text}", text.len());
        assert!(text.bytes().all(|c| (0x20..0x7f).contains(&c)), "{text}");
    }
}

/// The signature of the vectors above, as wallets give it: the header of a compressed key, or
/// BIP137's for a SegWit address.
#[cfg(feature = "cli")]
#[test]
fn a_signature_is_read_with_the_address_that_made_it() {
    const ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    const COMPRESSED: &str =
        "IAXk1JXqQeoTuOEhz8c8sDDxcu06tt8xMuzCx9mk9KjYa/12y8sk8aziloSHSuruygyhkXOMiHjAzNpIVaqpNv4=";
    const SEGWIT: &str =
        "KAXk1JXqQeoTuOEhz8c8sDDxcu06tt8xMuzCx9mk9KjYa/12y8sk8aziloSHSuruygyhkXOMiHjAzNpIVaqpNv4=";
    let text = author_text(&digest());
    for signature in [COMPRESSED, SEGWIT] {
        assert_eq!(
            Signed::by_address(&text, ADDRESS, signature),
            Ok(signed_text(&text, &key(1))),
            "{signature}"
        );
    }
    let refused = |text: &str, address: &str, signature: &str| {
        Signed::by_address(text, address, signature).expect_err("a signature that is not theirs")
    };
    assert!(refused("another text", ADDRESS, SEGWIT).contains("not the signature of the text"));
    assert!(refused(
        &text,
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        SEGWIT
    )
    .contains("not the signature of the text"));
    assert!(refused(&text, "", SEGWIT).starts_with("the address: "));
    assert!(refused(&text, ADDRESS, "").starts_with("the signature: "));
}
