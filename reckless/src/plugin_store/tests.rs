use std::collections::BTreeSet;

use bitcoin::{
    sighash::{Prevouts, SighashCache},
    TapSighashType,
};
use reckless_plugin_format::{
    admission::Compatibility,
    index::List,
    secp256k1::{Keypair, Message, Secp256k1},
    sha256,
    signature::{Signed, Statement},
    Hash, XOnlyPublicKey,
};
use serde_json::{json, Value};

use crate::{
    ffi::{PluginAdmission, PluginStop, PluginTrust, StoreFit},
    plugin_store::{file_for, Build, Reason, Saved, Signers, Store},
};

/// The seed of the reviewer the tests trust.
pub(crate) const REVIEWER: u8 = 9;
const SECOND_REVIEWER: u8 = 8;
const AUTHOR: u8 = 1;
const OTHER_AUTHOR: u8 = 2;

fn pair(seed: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = seed;
    Keypair::from_seckey_slice(&Secp256k1::new(), &secret).expect("a test key")
}

pub(crate) fn key(seed: u8) -> XOnlyPublicKey {
    pair(seed).x_only_public_key().0
}

/// What a signing device that holds the key of `seed` answers for `statement`.
pub(crate) fn sign(statement: &Statement, seed: u8) -> Signed {
    let sighash = SighashCache::new(statement.transaction())
        .taproot_key_spend_signature_hash(
            0,
            &Prevouts::All(&[Statement::coin(&key(seed))]),
            TapSighashType::Default,
        )
        .expect("a key path sighash");
    Signed {
        key: key(seed),
        signature: Secp256k1::signing_only()
            .sign_schnorr_no_aux_rand(&Message::from(sighash), &pair(seed)),
        batch: Vec::new(),
    }
}

fn digest(name: &str) -> sha256::Hash {
    sha256::Hash::hash(name.as_bytes())
}

fn host() -> Compatibility {
    Compatibility {
        iid: "dev.reckless.IPlugin/1.0".into(),
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        qt_major: 6,
        qt_minor: 8,
        arch_requirements: 1,
    }
}

/// The build `name` of the plugin "example", version 1.0.0.
fn build(name: &str, author: Option<u8>, reviewers: &[u8]) -> Build<'static> {
    Build {
        id: "example",
        version: "1.0.0",
        digest: digest(name),
        signers: Signers {
            author: author.map(key),
            reviewers: reviewers.iter().map(|seed| key(*seed)).collect(),
        },
    }
}

fn store(saved: Saved) -> Store {
    Store::of(saved, vec![key(REVIEWER), key(SECOND_REVIEWER)])
}

fn version(number: &str, author: u8, reviewers: &[u8], iid: &str) -> Value {
    json!({
        "version": number,
        "author_key": key(author),
        "access": [],
        "changes": "",
        "files": [{
            "url": "https://example.com/plugin.reckless",
            "sha256": digest(number),
            "size": 1000,
            "digest": digest(number),
            "reviewers": reviewers.iter().map(|seed| key(*seed)).collect::<Vec<_>>(),
            "target": {
                "iid": iid,
                "target_os": "linux",
                "target_arch": "x86_64",
                "qt_major": 6,
                "qt_minor": 6,
                "arch_requirements": 1,
            },
        }],
    })
}

/// A list of the plugin "example" with `versions`, and its alerts.
fn list(versions: Vec<Value>, disabled: &[u8], malicious: &[&str]) -> String {
    json!({
        "version": 1,
        "plugins": [{
            "id": "example",
            "name": "Example",
            "summary": "An example",
            "category": "tool",
            "license": "MIT",
            "repository": "https://example.com/plugin",
            "author": "Someone",
            "description": "",
            "versions": versions,
        }],
        "disabled_keys": disabled.iter().map(|seed| key(*seed)).collect::<Vec<_>>(),
        "malicious": malicious.iter().map(|name| digest(name)).collect::<Vec<_>>(),
    })
    .to_string()
}

fn take(saved: &mut Saved, text: String) {
    let list = List::parse(text.as_bytes(), false).expect("the test list is read");
    saved.take_list(text, &list, 1);
}

fn with_list(text: String) -> Saved {
    let mut saved = Saved::default();
    take(&mut saved, text);
    saved
}

fn current(number: &str) -> Value {
    version(number, AUTHOR, &[], &host().iid)
}

#[test]
fn what_may_be_installed_follows_the_signatures_and_where_it_comes_from() {
    let reviewed = build("new", Some(AUTHOR), &[REVIEWER]);
    let external = build("new", Some(AUTHOR), &[3]);
    let unsigned = build("new", None, &[]);
    let by_default = store(Saved::default());
    let allowing = store(Saved {
        allow_unreviewed: true,
        ..Default::default()
    });
    for (new, from_store, default, allowed) in [
        (
            &reviewed,
            true,
            PluginAdmission::Install,
            PluginAdmission::Install,
        ),
        (
            &reviewed,
            false,
            PluginAdmission::Install,
            PluginAdmission::Install,
        ),
        (
            &external,
            true,
            PluginAdmission::Confirm,
            PluginAdmission::Confirm,
        ),
        (
            &external,
            false,
            PluginAdmission::Unreviewed,
            PluginAdmission::Confirm,
        ),
        (
            &unsigned,
            true,
            PluginAdmission::Unreviewed,
            PluginAdmission::Unreviewed,
        ),
        (
            &unsigned,
            false,
            PluginAdmission::Unreviewed,
            PluginAdmission::Confirm,
        ),
    ] {
        let trust = by_default.trust(&new.signers);
        assert_eq!(
            by_default.admit(new, None, from_store),
            default,
            "{trust:?}, from the store: {from_store}, by default"
        );
        assert_eq!(
            allowing.admit(new, None, from_store),
            allowed,
            "{trust:?}, from the store: {from_store}, unreviewed allowed"
        );
    }
}

#[test]
fn only_a_review_lets_another_author_update_a_plugin() {
    let store = store(Saved {
        allow_unreviewed: true,
        ..Default::default()
    });
    let installed = build("old", Some(AUTHOR), &[]);
    let admit = |new: &Build| store.admit(new, Some(&installed), false);
    assert_eq!(
        admit(&build("new", Some(AUTHOR), &[])),
        PluginAdmission::Confirm
    );
    for author in [Some(OTHER_AUTHOR), None] {
        assert_eq!(
            admit(&build("new", author, &[])),
            PluginAdmission::OtherAuthor,
            "{author:?}"
        );
    }
    assert_eq!(
        admit(&build("new", Some(OTHER_AUTHOR), &[REVIEWER])),
        PluginAdmission::Install
    );
}

#[test]
fn a_trusted_author_needs_no_other_review() {
    let own = build("new", Some(REVIEWER), &[]);
    let trusting = store(Saved::default());
    assert_eq!(trusting.trust(&own.signers), PluginTrust::Reviewed);
    for from_store in [true, false] {
        assert_eq!(
            trusting.admit(&own, None, from_store),
            PluginAdmission::Install,
            "from the store: {from_store}"
        );
    }

    let disabling = store(with_list(list(vec![current("1.0.0")], &[REVIEWER], &[])));
    assert_eq!(disabling.trust(&own.signers), PluginTrust::Unsigned);
    assert_eq!(disabling.stop(&own), PluginStop::Key);
}

#[test]
fn a_malicious_build_is_refused_and_stopped_until_the_flag_is_lifted() {
    let mut saved = with_list(list(vec![current("1.0.0")], &[], &["1.0.0"]));
    let flagged = build("1.0.0", Some(AUTHOR), &[REVIEWER]);
    let flagging = store(saved.clone());
    assert_eq!(
        flagging.admit(&flagged, None, false),
        PluginAdmission::Malicious,
        "its review does not help"
    );
    assert_eq!(flagging.stop(&flagged), PluginStop::Malicious);
    assert!(flagging.check_runs(&flagged).is_err());
    assert_eq!(
        flagging.stop(&build("other", Some(AUTHOR), &[])),
        PluginStop::None
    );

    take(&mut saved, list(vec![current("1.0.0")], &[], &[]));
    let lifted = store(saved);
    assert_eq!(lifted.stop(&flagged), PluginStop::None);
    assert_eq!(lifted.check_runs(&flagged), Ok(()));
}

#[test]
fn a_disabled_key_stays_disabled_and_stops_what_no_other_review_covers() {
    let mut saved = with_list(list(vec![current("1.0.0")], &[REVIEWER], &[]));
    take(&mut saved, list(vec![current("1.0.0")], &[], &[]));
    assert_eq!(
        saved.disabled_keys,
        BTreeSet::from([key(REVIEWER)]),
        "a later list does not turn it back on"
    );
    let store = store(saved);
    let reviewed = build("new", Some(AUTHOR), &[REVIEWER]);
    assert_eq!(store.trust(&reviewed.signers), PluginTrust::External);
    assert_eq!(
        store.stop(&reviewed),
        PluginStop::Key,
        "not run on as an external plugin nobody warned of"
    );
    let twice = build("new", Some(AUTHOR), &[REVIEWER, SECOND_REVIEWER]);
    assert_eq!(store.trust(&twice.signers), PluginTrust::Reviewed);
    assert_eq!(store.stop(&twice), PluginStop::None);
    assert_eq!(
        store.stop(&build("new", Some(AUTHOR), &[])),
        PluginStop::None
    );
}

#[test]
fn a_disabled_author_key_counts_as_no_signature() {
    let store = store(Saved {
        allow_unreviewed: true,
        ..with_list(list(vec![current("1.0.0")], &[AUTHOR], &[]))
    });
    let external = build("new", Some(AUTHOR), &[]);
    assert_eq!(store.trust(&external.signers), PluginTrust::Unsigned);
    assert_eq!(store.stop(&external), PluginStop::Key);
    assert_eq!(
        store.admit(&external, None, true),
        PluginAdmission::Unreviewed,
        "the store never installs one unsigned"
    );
    let reviewed = build("new", Some(AUTHOR), &[REVIEWER]);
    assert_eq!(store.stop(&reviewed), PluginStop::None);
}

#[test]
fn a_build_accepted_for_one_reason_is_stopped_for_another() {
    let stopped = build("1.0.0", Some(AUTHOR), &[]);
    let mut saved = with_list(list(vec![current("1.0.0")], &[AUTHOR], &[]));
    saved.accepted.insert((stopped.digest, Reason::Key));
    let accepted = store(saved.clone());
    assert_eq!(accepted.check_runs(&stopped), Ok(()));
    let mark = accepted.mark(&stopped, None, true, &host());
    assert!(mark.stop == PluginStop::Key && mark.is_accepted);
    assert!(
        accepted
            .check_runs(&build("other", Some(AUTHOR), &[]))
            .is_err(),
        "another build is not accepted with it"
    );

    take(&mut saved, list(vec![current("1.0.0")], &[], &["1.0.0"]));
    let flagged = store(saved);
    assert!(flagged.check_runs(&stopped).is_err());
    assert!(!flagged.mark(&stopped, None, true, &host()).is_accepted);
    let update = build("2.0.0", Some(AUTHOR), &[REVIEWER]);
    let mark = flagged.mark(&update, Some(&stopped), true, &host());
    assert!(
        mark.stop == PluginStop::None && mark.is_opened_stopped,
        "the build still running is stopped, not its update"
    );
}

#[test]
fn an_update_is_the_newest_that_runs_here_and_may_be_installed() {
    let other_interface = version("4.0.0", AUTHOR, &[], "dev.reckless.IPlugin/2.0");
    let other_author = version("3.0.0", OTHER_AUTHOR, &[], &host().iid);
    let versions = vec![
        other_interface,
        other_author,
        current("2.0.0"),
        current("1.0.0"),
    ];
    let store = store(with_list(list(versions, &[], &[])));
    let installed = build("1.0.0", Some(AUTHOR), &[]);
    let mark = store.mark(&installed, None, true, &host());
    assert_eq!(mark.update, "2.0.0");
    assert!(!mark.is_unlisted);

    let plugin = store.list.plugin("example").expect("the plugin is listed");
    assert_eq!(
        file_for(&plugin.versions[0], &host()).err(),
        Some(StoreFit::OtherInterface)
    );
    let mut old_qt = host();
    old_qt.qt_minor = 5;
    assert_eq!(
        file_for(&plugin.versions[2], &old_qt).err(),
        Some(StoreFit::OtherPlatform)
    );
}

#[test]
fn a_frozen_version_is_shown_and_neither_installed_nor_an_update() {
    let mut frozen = current("2.0.0");
    frozen["frozen"] = json!(true);
    let store = store(with_list(list(vec![frozen, current("1.0.0")], &[], &[])));
    let installed = build("1.0.0", Some(AUTHOR), &[]);
    let mark = store.mark(&installed, None, true, &host());
    assert_eq!(mark.update, "", "a frozen version is no update");

    let plugin = store.list.plugin("example").expect("the plugin is listed");
    let fits: Vec<_> = plugin
        .versions
        .iter()
        .map(|release| {
            let view = store.version_view(plugin, release, None, &host());
            (view.version, view.fit)
        })
        .collect();
    assert_eq!(
        fits,
        [
            ("2.0.0".to_string(), StoreFit::Frozen),
            ("1.0.0".to_string(), StoreFit::Fits),
        ]
    );

    let running = build("2.0.0", Some(AUTHOR), &[]);
    let mark = store.mark(&running, None, true, &host());
    assert!(!mark.is_unlisted, "a frozen version is still listed");
    assert_eq!(store.check_runs(&running), Ok(()));
}

#[test]
fn only_a_plugin_of_the_store_is_said_to_be_no_longer_listed() {
    let dropped = build("0.9.0", Some(AUTHOR), &[]);
    let never_read = store(Saved::default());
    assert!(!never_read.mark(&dropped, None, true, &host()).is_unlisted);

    let read = store(with_list(list(vec![current("1.0.0")], &[], &[])));
    assert!(read.mark(&dropped, None, true, &host()).is_unlisted);
    assert!(!read.mark(&dropped, None, false, &host()).is_unlisted);

    let mut newer = current("0.9.0");
    newer["access"] = json!(["camera"]);
    let partial = store(with_list(list(vec![current("1.0.0"), newer], &[], &[])));
    assert!(
        !partial.mark(&dropped, None, true, &host()).is_unlisted,
        "a version this Reckless does not read may be that one"
    );
}

#[test]
fn what_is_saved_reads_back() {
    let mut saved = with_list(list(vec![current("1.0.0")], &[AUTHOR], &["1.0.0"]));
    saved.accepted.insert((digest("1.0.0"), Reason::Malicious));
    let text = serde_json::to_string(&saved).expect("write the state");
    let read: Saved = serde_json::from_str(&text).expect("read the state");
    assert_eq!(read.accepted, saved.accepted);
    assert_eq!(read.disabled_keys, saved.disabled_keys);
    assert_eq!(
        store(read).stop(&build("1.0.0", None, &[])),
        PluginStop::Malicious
    );
}
