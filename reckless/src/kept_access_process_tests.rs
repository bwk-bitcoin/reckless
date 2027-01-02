use bitcoin::hashes::{sha256, Hash};
use reckless_plugin_format::{
    bundle::{with_signatures, Contents},
    signature::{author_text, review_text, Signatures},
};

use crate::{
    app_state::{app_plugin_access_request, app_plugin_answers, app_set_plugin_access},
    ffi::{PluginAccess, PluginGrant},
    plugin_bundle::{self, plugin_library},
    plugin_store::tests::{signed_text, REVIEWER},
    removal_process_tests::{bundle_bytes, install, library, run_scenario, write_bundle, PLUGIN},
};

#[test]
fn an_update_keeps_the_access_answers_only_when_its_author_and_access_are_the_same() {
    run_scenario("kept-access");
}

/// The library of one version: its own bytes, so its own answers.
fn version_library(version: &str) -> Vec<u8> {
    let mut library = library();
    library.extend(version.as_bytes());
    library
}

fn hash(version: &str) -> String {
    sha256::Hash::hash(&version_library(version)).to_string()
}

/// Imports `version`, signed by the author whose secret key is `author`, if any, and
/// `reviewed` or not.
fn import(
    version: &str,
    author: Option<u8>,
    reviewed: bool,
    access: &[&str],
) -> Result<String, String> {
    let mut bytes = bundle_bytes(version, &version_library(version), access);
    if let Some(author) = author {
        let contents = Contents::read(&bytes, None).expect("read the unsigned bundle");
        let mut signatures = Signatures::by_author(
            &contents.digest,
            signed_text(&author_text(&contents.digest), author),
        )
        .expect("sign as the author");
        if reviewed {
            let text = review_text(&contents.digest, &signatures.author.key);
            signatures
                .review(&contents.digest, signed_text(&text, REVIEWER))
                .expect("review the bundle");
        }
        bytes = with_signatures(&bytes, &signatures).expect("sign the bundle");
    }
    install(&write_bundle(version, &bytes))
}

fn update(version: &str, author: Option<u8>, access: &[&str]) {
    assert_eq!(import(version, author, false, access), Ok(PLUGIN.into()));
}

fn answer(version: &str) {
    let request = app_plugin_access_request(PLUGIN.into(), hash(version));
    assert!(request.is_ok, "grant request: {}", request.error);
    let access = PluginAccess {
        account: PluginGrant::Allowed,
        keys: PluginGrant::Denied,
        ..request.access
    };
    assert_eq!(app_set_plugin_access(access, request.storage_epoch), "");
}

/// The Accounts, Labels and Keys answers of `version`.
fn answers(version: &str) -> [PluginGrant; 3] {
    let access = app_plugin_answers(PLUGIN.into(), hash(version));
    [access.account, access.labels, access.keys]
}

pub(crate) fn run() {
    let unasked = [PluginGrant::Unasked; 3];
    let answered = [
        PluginGrant::Allowed,
        PluginGrant::Unasked,
        PluginGrant::Denied,
    ];
    let access = ["accounts", "keys"];

    update("1.0.0", Some(1), &access);
    answer("1.0.0");
    update("1.1.0", Some(1), &["keys", "accounts"]);
    assert_eq!(
        answers("1.1.0"),
        answered,
        "the same author and access keep the answers, the refusal too"
    );
    assert!(!plugin_library(PLUGIN.into()).has_answered_access);

    update("1.2.0", Some(1), &["accounts", "labels"]);
    assert_eq!(answers("1.2.0"), unasked, "another access is asked again");
    let opened = plugin_library(PLUGIN.into());
    assert!(opened.access.labels && !opened.access.keys && !opened.access.state);
    assert!(
        opened.has_answered_access
            && opened.answered_access.account
            && opened.answered_access.keys
            && !opened.answered_access.labels,
        "the access answered last is kept to show what changed"
    );

    // Never answered, 1.2.0 is not what the next one is compared with.
    update("1.3.0", Some(1), &["accounts", "labels", "saved_data"]);
    assert_eq!(answers("1.3.0"), unasked);
    let opened = plugin_library(PLUGIN.into());
    assert!(opened.has_answered_access && opened.answered_access.keys);

    // Going back to a version answered finds its answers.
    update("1.1.0", Some(1), &access);
    assert_eq!(answers("1.1.0"), answered);
    assert_eq!(
        import("2.0.0", Some(2), false, &access),
        Err("OtherAuthor".into()),
        "another author needs a review"
    );
    assert_eq!(answers("1.1.0"), answered, "what was installed is left");
    assert_eq!(import("2.0.0", Some(2), true, &access), Ok(PLUGIN.into()));
    assert_eq!(answers("2.0.0"), unasked, "another author is asked again");
    assert!(!plugin_library(PLUGIN.into()).has_answered_access);

    assert_eq!(plugin_bundle::remove(PLUGIN), Ok(()));
    update("1.1.0", None, &access);
    update("3.0.0", None, &access);
    assert_eq!(
        answers("3.0.0"),
        unasked,
        "an unsigned update may come from anyone"
    );
}
