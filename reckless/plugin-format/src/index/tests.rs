use serde_json::{json, Value};

use crate::{
    bundle::tests::key,
    index::{compare_versions, List},
};

const DIGEST: &str = "50259551df2b3f50178ddc0080e348b173e280756309ee9d94e1de8c1468b44e";

fn version(number: &str) -> Value {
    json!({
        "version": number,
        "author_key": key(1).x_only_public_key().0,
        "access": ["accounts"],
        "changes": "",
        "files": [{
            "url": "https://example.com/plugin.reckless",
            "sha256": DIGEST,
            "size": 1000,
            "digest": DIGEST,
            "reviewers": [],
            "target": {
                "iid": "dev.reckless.IPlugin/1.0",
                "target_os": "linux",
                "target_arch": "x86_64",
                "qt_major": 6,
                "qt_minor": 6,
                "arch_requirements": 1,
            },
        }],
    })
}

fn plugin(id: &str) -> Value {
    json!({
        "id": id,
        "name": "Plugin",
        "summary": "A plugin",
        "category": "tool",
        "license": "MIT",
        "repository": "https://example.com/plugin",
        "author": "Someone",
        "description": "# A plugin",
        "versions": [version("2.0.0"), version("1.0.0")],
    })
}

fn list(plugins: Vec<Value>) -> Value {
    json!({
        "version": 1,
        "plugins": plugins,
        "disabled_keys": [key(2).x_only_public_key().0],
        "malicious": [DIGEST],
    })
}

fn parse(list: &Value) -> Result<List, String> {
    List::parse(list.to_string().as_bytes(), false)
}

fn ids(list: &List) -> Vec<&str> {
    list.plugins
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect()
}

#[test]
fn what_a_newer_store_lists_hides_neither_the_rest_nor_the_alerts() {
    let mut newer = plugin("newer");
    newer["category"] = json!("game");
    let mut partly = plugin("partly");
    partly["versions"][0]["access"] = json!(["accounts", "camera"]);
    let answer = list(vec![newer, partly, plugin("known")]);
    let read = parse(&answer).expect("the list is read");
    assert_eq!(ids(&read), ["partly", "known"]);
    let partly = read.plugin("partly").expect("it has a version left");
    assert_eq!(partly.versions.len(), 1);
    assert_eq!(partly.versions[0].version, "1.0.0");
    assert_eq!(
        read.partial.iter().collect::<Vec<_>>(),
        ["newer", "partly"],
        "what is missing of them is not known"
    );
    assert!(read.disabled_keys.contains(&key(2).x_only_public_key().0));
    assert_eq!(read.malicious.len(), 1);
}

#[test]
fn a_plugin_listed_wrongly_is_left_out() {
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut edited = plugin("edited");
        edit(&mut edited);
        let read = parse(&list(vec![edited, plugin("known")])).expect("the list is read");
        assert_eq!(ids(&read), ["known"]);
    };
    refused(&|p| p["id"] = json!("../edited"));
    refused(&|p| p["name"] = json!("two\nlines"));
    refused(&|p| p["repository"] = json!("javascript:alert(1)"));
    refused(&|p| p["versions"] = json!([]));
    refused(&|p| {
        for index in 0..2 {
            p["versions"][index]["files"][0]
                .as_object_mut()
                .expect("a file")
                .remove("url");
        }
    });
    refused(&|p| p["versions"] = json!([version("1.0.0"), version("2.0.0")]));
    refused(&|p| {
        for index in 0..2 {
            p["versions"][index]["files"][0]["url"] = json!("http://example.com/plugin.reckless");
        }
    });

    let twice = parse(&list(vec![plugin("known"), plugin("known")])).expect("the list is read");
    assert_eq!(ids(&twice), ["known"], "one plugin per id");
}

#[test]
fn a_list_without_valid_alerts_is_refused() {
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut edited = list(vec![plugin("known")]);
        edit(&mut edited);
        parse(&edited).expect_err("an edited list")
    };
    assert!(refused(&|l| l["version"] = json!(2)).contains("plugin list version 2, expected 1"));
    assert!(refused(&|l| {
        l.as_object_mut()
            .expect("an object")
            .remove("disabled_keys");
    })
    .contains("missing field `disabled_keys`"));
    refused(&|l| l["disabled_keys"] = json!(["00"]));
    refused(&|l| l["malicious"] = json!(["dutch"]));
}

#[test]
fn only_a_local_store_may_give_files_of_this_machine() {
    let mut served = plugin("local");
    served["versions"] = json!([version("1.0.0")]);
    served["versions"][0]["files"][0]["url"] = json!("http://127.0.0.1:8080/plugin.reckless");
    let answer = list(vec![served]).to_string();
    let read = |local| List::parse(answer.as_bytes(), local).expect("the list is read");
    assert_eq!(ids(&read(true)), ["local"]);
    assert!(ids(&read(false)).is_empty());
}

#[test]
fn versions_are_ordered_as_numbers() {
    assert!(compare_versions("1.10.0", "1.9.0").is_gt());
    assert!(compare_versions("1.0.0-beta", "1.0.0").is_lt());
    assert!(compare_versions("one", "0.0.1").is_lt());
}
