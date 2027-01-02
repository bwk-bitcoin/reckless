use std::{fs, path::Path};

use temp_dir::TempDir;

use crate::{
    bundle::tests::{key, reviewed, signed, unsigned},
    index::{Category, Index},
    repo::{add, read},
};

const URL: &str = "https://example.com/dutch.reckless";

/// Fills what `add` leaves to the author of a plugin.
fn complete(root: &Path) {
    let path = root.join("plugins/dutch/plugin.toml");
    let text = fs::read_to_string(&path).expect("read the new plugin");
    let text = text.replace("license = \"\"", "license = \"MIT\"").replace(
        "repository = \"\"",
        "repository = \"https://example.com/dutch\"",
    );
    fs::write(path, text).expect("complete the new plugin");
}

fn replace(root: &Path, file: &str, from: &str, to: &str) {
    let path = root.join("plugins/dutch").join(file);
    let text = fs::read_to_string(&path).expect("read a file of the repo");
    assert!(text.contains(from), "{file} holds {from}");
    fs::write(path, text.replace(from, to)).expect("edit a file of the repo");
}

#[test]
fn a_signed_bundle_is_added_and_listed_newest_first() {
    let dir = TempDir::new().expect("repo dir");
    let root = dir.path();
    assert_eq!(
        add(root, &unsigned("1.0.0"), URL),
        Err("the bundle is not signed by its author".into())
    );
    let first = signed(&unsigned("1.9.0"), 1);
    add(root, &first, URL).expect("add the first version");
    assert!(
        read(root)
            .expect_err("nothing is filled")
            .contains("no license"),
        "what is left to write is asked"
    );
    complete(root);
    let second = reviewed(&signed(&unsigned("1.10.0"), 1), 2);
    add(root, &second, URL).expect("add the second version");

    let index = read(root).expect("the repo is valid");
    assert_eq!(index.plugins.len(), 1);
    let plugin = &index.plugins[0];
    assert_eq!(plugin.about.category, Category::Translation);
    let versions: Vec<_> = plugin.versions.iter().map(|v| v.version.as_str()).collect();
    assert_eq!(versions, ["1.10.0", "1.9.0"], "by version, not by name");
    assert_eq!(
        plugin.versions[0].details.files[0].reviewers,
        [key(2).x_only_public_key().0]
    );
    for (release, bundle) in plugin.versions.iter().zip([&second, &first]) {
        release.details.files[0]
            .open(plugin, release, bundle, None)
            .expect("the repo says what the bundle is");
    }
    assert!(plugin.versions[0].details.files[0]
        .open(plugin, &plugin.versions[0], &first, None)
        .expect_err("another bundle")
        .contains("its SHA-256 is another one"));

    // Added again, a version's bundle takes the place of the one before.
    add(root, &reviewed(&second, 3), URL).expect("add a second review");
    let index = read(root).expect("the repo is valid");
    assert_eq!(index.plugins[0].versions[0].details.files.len(), 1);
    assert_eq!(
        index.plugins[0].versions[0].details.files[0]
            .reviewers
            .len(),
        2
    );

    let text = serde_json::to_string(&index).expect("the list is JSON");
    assert_eq!(
        serde_json::from_str::<Index>(&text).expect("the list opens"),
        index
    );
}

#[test]
fn what_has_no_address_is_in_the_repo_and_not_listed() {
    let dir = TempDir::new().expect("repo dir");
    let root = dir.path();
    let bundle = signed(&unsigned("1.0.0"), 1);
    let release = root.join("plugins/dutch/1.0.0.toml");
    add(root, &bundle, "").expect("add a version with no address");
    complete(root);
    let index = read(root).expect("the repo is valid");
    assert_eq!(index.plugins[0].versions.len(), 1);
    assert_eq!(index.listed(), Index::default());

    let text = fs::read_to_string(&release).expect("read the version");
    assert!(!text.contains("url"), "{text}");
    fs::remove_file(&release).expect("remove the version");
    let index = read(root).expect("a plugin with no version is valid");
    assert_eq!(index.plugins.len(), 1);
    assert_eq!(index.listed(), Index::default());

    add(root, &bundle, URL).expect("release the version");
    add(root, &signed(&unsigned("2.0.0"), 1), "").expect("add the next one");
    let index = read(root).expect("the repo is valid");
    assert_eq!(index.plugins[0].versions.len(), 2);
    let listed = index.listed();
    let versions: Vec<_> = listed.plugins[0]
        .versions
        .iter()
        .map(|v| v.version.as_str())
        .collect();
    assert_eq!(versions, ["1.0.0"], "the released one only");
}

#[test]
fn a_frozen_version_stays_listed_and_frozen() {
    let dir = TempDir::new().expect("repo dir");
    let root = dir.path();
    let bundle = signed(&unsigned("1.0.0"), 1);
    add(root, &bundle, URL).expect("add a version");
    complete(root);
    let index = read(root).expect("the repo is valid");
    assert!(!index.plugins[0].versions[0].details.frozen);
    replace(
        root,
        "1.0.0.toml",
        "access = []",
        "access = []\nfrozen = true",
    );
    add(root, &reviewed(&bundle, 2), URL).expect("add its review");
    let listed = read(root).expect("the repo is valid").listed();
    assert!(listed.plugins[0].versions[0].details.frozen);
}

#[test]
fn a_repo_that_says_something_wrong_is_refused() {
    for (file, from, to, fragment) in [
        ("plugin.toml", "name = ", "title = ", "missing field `name`"),
        (
            "plugin.toml",
            "category = \"translation\"",
            "category = \"game\"",
            "unknown variant",
        ),
        (
            "plugin.toml",
            "https://example.com/dutch",
            "http://example.com/dutch",
            "is not https://",
        ),
        ("1.0.0.toml", URL, "file:///etc/passwd", "is not https://"),
        (
            "1.0.0.toml",
            "access = []",
            "access = [\"labels\"]",
            "needs Accounts",
        ),
        (
            "1.0.0.toml",
            "access = []",
            "access = [\"network\"]",
            "unknown variant",
        ),
        (
            "1.0.0.toml",
            "author_key = \"79",
            "author_key = \"7",
            "author_key",
        ),
    ] {
        let dir = TempDir::new().expect("repo dir");
        add(dir.path(), &signed(&unsigned("1.0.0"), 1), URL).expect("add a version");
        complete(dir.path());
        read(dir.path()).expect("the repo is valid before the change");
        replace(dir.path(), file, from, to);
        let error = read(dir.path()).expect_err(fragment);
        assert!(
            error.contains(fragment),
            "expected '{fragment}', got '{error}'"
        );
    }
}

#[test]
fn a_bundle_of_another_plugin_or_key_is_not_the_one_listed() {
    let dir = TempDir::new().expect("repo dir");
    let bundle = signed(&unsigned("1.0.0"), 1);
    add(dir.path(), &bundle, URL).expect("add a version");
    complete(dir.path());
    let index = read(dir.path()).expect("the repo is valid");
    let plugin = &index.plugins[0];
    let release = &plugin.versions[0];
    let file = &release.details.files[0];
    let error = |edit: &dyn Fn(&mut Index)| {
        let mut edited = index.clone();
        edit(&mut edited);
        let plugin = &edited.plugins[0];
        file.open(plugin, &plugin.versions[0], &bundle, None)
            .expect_err("another listing")
    };
    assert!(error(&|i| i.plugins[0].id = "fake".into()).contains("its id is 'dutch'"));
    assert!(error(&|i| i.plugins[0].about.author = "Me".into()).contains("its author is"));
    assert!(error(&|i| {
        i.plugins[0].versions[0].details.author_key = key(3).x_only_public_key().0;
    })
    .contains("signed by another author key"));
    assert!(file.open(plugin, release, &bundle, None).is_ok());
}
