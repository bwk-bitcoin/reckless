use bitcoin::hashes::{sha256, Hash};
use reckless_plugin_format::{
    bundle::{with_signatures, Contents},
    secp256k1::{Keypair, Secp256k1},
    signature::Signatures,
};

use crate::{
    app_state::{app_plugin_access_request, app_plugin_answers, app_set_plugin_access},
    ffi::{PluginAccess, PluginGrant},
    plugin_bundle::{install, plugin_library},
    removal_process_tests::{bundle_bytes, host, library, run_scenario, write_bundle, PLUGIN},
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

/// Installs `version`, signed by the author whose secret key is `author`, if any.
fn update(version: &str, author: Option<u8>, access: &[&str]) {
    let mut bytes = bundle_bytes(version, &version_library(version), access);
    if let Some(author) = author {
        let mut secret = [0; 32];
        secret[31] = author;
        let key = Keypair::from_seckey_slice(&Secp256k1::new(), &secret).expect("author key");
        let contents = Contents::read(&bytes, None).expect("read the unsigned bundle");
        bytes = with_signatures(&bytes, &Signatures::by_author(&contents.digest, &key))
            .expect("sign the bundle");
    }
    let path = write_bundle(version, &bytes);
    assert_eq!(install(&path, &host()), Ok(PLUGIN.into()));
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
    update("2.0.0", Some(2), &access);
    assert_eq!(answers("2.0.0"), unasked, "another author is asked again");
    assert!(!plugin_library(PLUGIN.into()).has_answered_access);

    update("1.1.0", None, &access);
    update("3.0.0", None, &access);
    assert_eq!(
        answers("3.0.0"),
        unasked,
        "an unsigned update may come from anyone"
    );
}
