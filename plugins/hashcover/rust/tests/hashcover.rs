//! mr() policies and accounts of the hashcover plugin: the policy and its backups, SHRINCS
//! key issuance by hot signers, address reveal gated on the keys, the stores the plugin
//! writes, and spends through the cheapest leaf and through each backup on the hashcover
//! node (`HASHCOVER_BITCOIND`).

use std::str::FromStr;

use bitcoin::{bip32::DerivationPath, Amount};
use bwk::{
    bwk_keys::shrincs::bdk::BdkShrincs,
    bwk_sign::{
        bwk_descriptor::descriptor::Descriptor, hot_signer::HotSigner,
        shrincs_table::ShrincsIssuance,
    },
    bwk_tx::bwk_psbt::PsbtV2,
};
use bwk_utils::test::{
    electrsd::bitcoind::bitcoincore_rpc::RpcApi,
    regtest::{bootstrap_hashcover_electrs, generate},
};
use reckless_hashcover::{
    account::{open_account, MrAccount},
    policy::{account_path, compile_policy, review_policy},
    AccountConfig, Backup, Network, PolicyKey, PolicyPath, PolicySpec, ReviewPath, ShrincsRequest,
    StoreFile,
};

mod node;

const ALICE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn signer(mnemonic: &str) -> HotSigner {
    HotSigner::new_from_mnemonics(bitcoin::Network::Regtest, mnemonic).expect("test mnemonic")
}

fn key(signer: &HotSigner) -> PolicyKey {
    let path = DerivationPath::from_str(&account_path(Network::Regtest)).expect("account path");
    PolicyKey {
        fingerprint: signer.fingerprint().to_string(),
        xpub: signer.xpub(&path).xkey.to_string(),
    }
}

/// Alice and Bob both sign, or Bob alone after 10 blocks.
fn spec(alice: &HotSigner, bob: &HotSigner) -> PolicySpec {
    let (a, b) = (key(alice), key(bob));
    PolicySpec {
        network: Network::Regtest,
        paths: vec![
            PolicyPath {
                fingerprints: vec![a.fingerprint.clone(), b.fingerprint.clone()],
                threshold: 2,
                relative_blocks: 0,
            },
            PolicyPath {
                fingerprints: vec![b.fingerprint.clone()],
                threshold: 1,
                relative_blocks: 10,
            },
        ],
        keys: vec![a, b],
    }
}

/// (backup, threshold, signers, timelock) of each path, for comparing.
fn shape(paths: &[ReviewPath]) -> Vec<(Backup, u32, usize, u32)> {
    paths
        .iter()
        .map(|path| {
            (
                path.backup,
                path.threshold,
                path.fingerprints.len(),
                path.relative_blocks,
            )
        })
        .collect()
}

#[test]
fn a_policy_compiles_to_mr_with_its_backups_labelled() {
    let (alice, bob) = (signer(ALICE), signer(BOB));
    let compiled = compile_policy(&spec(&alice, &bob));
    assert!(compiled.is_ok, "compile failed: {}", compiled.error);
    assert!(
        compiled.descriptor.starts_with("mr("),
        "an mr() descriptor: {}",
        compiled.descriptor
    );
    assert_eq!(
        shape(&compiled.paths),
        vec![
            (Backup::None, 2, 2, 0),
            (Backup::None, 1, 1, 10),
            (Backup::MusigFails, 2, 2, 0),
            (Backup::Secp256k1Broken, 2, 2, 0),
            (Backup::Both, 2, 2, 0),
            (Backup::Secp256k1Broken, 1, 1, 10),
        ],
        "the review of {}",
        compiled.descriptor
    );
    let reviewed = review_policy(&compiled.descriptor);
    assert!(reviewed.is_ok, "review failed: {}", reviewed.error);
    assert_eq!(shape(&reviewed.paths), shape(&compiled.paths));
}

#[test]
fn a_policy_without_a_path_or_with_an_unknown_key_is_refused() {
    let (alice, bob) = (signer(ALICE), signer(BOB));
    let mut empty = spec(&alice, &bob);
    empty.paths.clear();
    let refused = compile_policy(&empty);
    assert!(!refused.is_ok);
    assert_eq!(refused.error, "a policy needs a spend path");

    let mut unknown = spec(&alice, &bob);
    unknown.paths[1].fingerprints = vec!["deadbeef".into()];
    let refused = compile_policy(&unknown);
    assert!(!refused.is_ok);
    assert_eq!(refused.error, "key deadbeef is not in the policy");

    let tr = review_policy(&format!("tr({})", key(&alice).xpub));
    assert!(!tr.is_ok, "a tr() descriptor is not an mr() policy");
}

fn issuance(request: &ShrincsRequest) -> ShrincsIssuance {
    ShrincsIssuance {
        fingerprint: request.fingerprint.parse().expect("fingerprint"),
        path: request.path.parse().expect("path"),
        leg: request.leg,
        start: request.start,
        end: request.end,
    }
}

/// Every key `account` asks for, issued by the signer it names.
fn issue_all(account: &MrAccount, signers: &[&HotSigner]) {
    for request in account.shrincs_requests() {
        let signer = signers
            .iter()
            .find(|signer| signer.fingerprint().to_string() == request.fingerprint)
            .expect("a signer of the policy");
        let keys: Vec<String> = signer
            .issue_shrincs_keys(&BdkShrincs, &issuance(&request))
            .expect("hot issuance")
            .iter()
            .map(|key| hex::encode(key.to_byte_array()))
            .collect();
        assert_eq!(account.accept_shrincs_keys(&request, &keys), "");
    }
}

fn config(descriptor: &str, electrum: &str) -> AccountConfig {
    AccountConfig {
        id: "hashcover-test".into(),
        network: Network::Regtest,
        descriptor: descriptor.into(),
        electrum: electrum.into(),
    }
}

#[test]
fn addresses_are_revealed_once_the_signers_issued_their_keys() {
    let (alice, bob) = (signer(ALICE), signer(BOB));
    let descriptor = compile_policy(&spec(&alice, &bob)).descriptor;
    let mut account = open_account(&config(&descriptor, ""), &[]);
    assert!(account.is_ok(), "open failed: {}", account.error());

    let requests = account.shrincs_requests();
    let mut fingerprints: Vec<String> = requests.iter().map(|r| r.fingerprint.clone()).collect();
    fingerprints.sort();
    fingerprints.dedup();
    assert_eq!(
        fingerprints,
        vec![
            alice.fingerprint().to_string(),
            bob.fingerprint().to_string()
        ]
    );
    let missing = account.new_receive_address();
    assert!(!missing.is_ok);
    assert!(
        missing.keys_missing,
        "refused for its keys: {}",
        missing.error
    );

    let mut foreign = requests[0].clone();
    foreign.fingerprint = "deadbeef".into();
    assert_ne!(
        account.accept_shrincs_keys(&foreign, &[hex::encode([1u8; 48])]),
        "",
        "an issuance the descriptor does not ask for is refused"
    );

    issue_all(&account, &[&alice, &bob]);
    assert!(account.shrincs_requests().is_empty());
    let address = account.new_receive_address();
    assert!(address.is_ok, "reveal failed: {}", address.error);
    assert!(
        address.address.starts_with("bcrt1z"),
        "a P2MR address: {}",
        address.address
    );
    assert_eq!(address.path, "0/1");
    assert!(!address.shrincs_keys.is_empty());
    for key in &address.shrincs_keys {
        let fingerprints = [
            alice.fingerprint().to_string(),
            bob.fingerprint().to_string(),
        ];
        assert!(
            fingerprints
                .iter()
                .any(|fp| key.starts_with(&format!("[{fp}/87'/1'/0'/"))),
            "a SHRINCS key of a signer: {key}"
        );
        assert_eq!(key.rsplit(']').next().map(str::len), Some(96));
    }

    let files = account.changed_files();
    assert!(
        files
            .iter()
            .any(|file| file.name == "wallet.shrincs_keys.json"),
        "the key table is written: {:?}",
        files.iter().map(|file| &file.name).collect::<Vec<_>>()
    );
    assert_eq!(account.close(), "");
    drop(account);

    let mut reopened = open_account(&config(&descriptor, ""), &files);
    assert!(reopened.is_ok(), "reopen failed: {}", reopened.error());
    assert!(reopened.shrincs_requests().is_empty(), "the keys were kept");
    let next = reopened.new_receive_address();
    assert!(next.is_ok, "reveal after reopen failed: {}", next.error);
    assert_eq!(next.path, "0/2");
}

#[test]
fn a_store_file_that_is_not_json_refuses_the_account() {
    let (alice, bob) = (signer(ALICE), signer(BOB));
    let descriptor = compile_policy(&spec(&alice, &bob)).descriptor;
    let broken = StoreFile {
        name: "wallet.shrincs_keys.json".into(),
        data: b"not json".to_vec(),
    };
    let account = open_account(&config(&descriptor, ""), &[broken]);
    assert!(!account.is_ok());
    assert!(
        account.error().starts_with("unreadable store file"),
        "{}",
        account.error()
    );
}

/// Signs `psbt` with each of `signers` for `descriptor`, in `rounds` rounds: two for a
/// musig() leaf, its nonces then its partial signatures.
fn sign(psbt: &str, descriptor: &str, signers: &[&HotSigner], rounds: usize) -> String {
    let wallet = Descriptor::from_str(descriptor)
        .expect("descriptor")
        .into_miniscript()
        .expect("miniscript");
    let v2 = PsbtV2::deserialize(&hex::decode(psbt).expect("hex")).expect("PSBTv2");
    let mut v0 = v2.into_bitcoin_psbt().expect("PSBTv0");
    for _ in 0..rounds {
        for signer in signers {
            signer.inner_sign(&mut v0, &wallet).expect("hot signature");
        }
    }
    let signed = PsbtV2::from_bitcoin_psbt(v0).expect("PSBTv2");
    hex::encode(signed.serialize().expect("serialize"))
}

#[test]
#[ignore = "needs HASHCOVER_BITCOIND, a bitcoind of the hashcover fork"]
fn spends_through_the_cheapest_leaf_and_each_backup_on_the_hashcover_node() {
    let (url, port, _electrsd, bitcoind) = bootstrap_hashcover_electrs();
    let (alice, bob) = (signer(ALICE), signer(BOB));
    let descriptor = compile_policy(&spec(&alice, &bob)).descriptor;
    let mut account = open_account(&config(&descriptor, &format!("{url}:{port}")), &[]);
    assert!(account.is_ok(), "open failed: {}", account.error());
    issue_all(&account, &[&alice, &bob]);

    let paths = account.spend_paths();
    let backups: Vec<(i32, Backup)> = paths
        .iter()
        .enumerate()
        .filter(|(_, path)| path.relative_blocks == 0)
        .map(|(index, path)| (index as i32, path.backup))
        .collect();
    assert_eq!(
        backups,
        vec![
            (0, Backup::None),
            (2, Backup::MusigFails),
            (3, Backup::Secp256k1Broken),
            (4, Backup::Both),
        ]
    );

    let client = &bitcoind.client;
    let sink = client
        .get_new_address(None, None)
        .expect("node address")
        .assume_checked();
    // The cheapest leaf is the musig() one, signed in two rounds like the PQ backup
    // of the musig() path.
    let spends = [
        (-1, Backup::None, 2),
        (2, Backup::MusigFails, 1),
        (3, Backup::Secp256k1Broken, 2),
        (4, Backup::Both, 1),
    ];
    for (path, backup, rounds) in spends {
        let address = account.new_receive_address();
        assert!(address.is_ok, "reveal failed: {}", address.error);
        let funding = client
            .send_to_address(
                &bitcoin::Address::from_str(&address.address)
                    .expect("address")
                    .assume_checked(),
                Amount::from_sat(200_000),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .expect("fund the account");
        generate(&bitcoind, 1);
        assert!(
            node::holds_confirmed(&mut account, &funding.to_string()),
            "the account sees its coin"
        );

        let cheapest = account.prepare_spend(&sink.to_string(), 50_000, 2_000, -1);
        assert!(cheapest.is_ok, "cheapest: {}", cheapest.error);
        let spend = account.prepare_spend(&sink.to_string(), 50_000, 2_000, path);
        assert!(spend.is_ok, "{backup:?}: {}", spend.error);
        if matches!(backup, Backup::Secp256k1Broken | Backup::Both) {
            // Two SHRINCS signatures of 5778 bytes, a witness byte a quarter vbyte, at
            // 2 sat/vB.
            assert!(
                spend.fee > cheapest.fee + 5_000,
                "{backup:?} costs its SHRINCS signatures: {} against {}",
                spend.fee,
                cheapest.fee
            );
        }
        let signed = sign(&spend.psbt, &descriptor, &[&alice, &bob], rounds);
        let sent = account.finalize_and_broadcast(&signed);
        assert!(sent.is_ok, "{backup:?} broadcast: {}", sent.error);
        generate(&bitcoind, 1);
        assert!(
            node::holds_confirmed(&mut account, &sent.txid),
            "the spend is seen, its change confirmed"
        );
    }
    assert_eq!(account.close(), "");
}
