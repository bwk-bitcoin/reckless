//! The plugin's signers on an mr() wallet, bwk's QR peer standing in for a BIP-377
//! device such as Kern: its key and capabilities, SHRINCS key issuance answered a
//! prefix at a time and refilled, Address Verification version 2 with the address's
//! SHRINCS keys, signatures-only answers merged (SHRINCS ones stateless or stateful),
//! the wallet registered when the device asks for it, nonce cache sessions, and spends
//! on the hashcover node (`HASHCOVER_BITCOIND`) through the musig() leaf, in one
//! exchange on a nonce cache session and in two rounds over QR, and through each
//! backup.

use std::{collections::BTreeSet, str::FromStr};

use bip377::{
    backend::{rust_bitcoin::RustBitcoin, Backend},
    ll::{
        decode, encode_response, request, response, types::ShrincsKey, Message, Request, Response,
    },
};
use bitcoin::{
    absolute::LockTime, bip32::DerivationPath, transaction::Version, Amount, OutPoint, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Witness,
};
use bwk::{
    bwk_descriptor::wallet::WalletDescriptor,
    bwk_sign::{
        hot_signer::HotSigner,
        qr_musig::{encode_record, encode_registered, QrMusigPeer, QrMusigPeerRecord},
    },
    bwk_tx::bwk_psbt::PsbtV2,
    persist::{backend::noop::NoopBackend, storage::ram::RamStore},
};
use bwk_utils::test::{
    electrsd::bitcoind::bitcoincore_rpc::RpcApi,
    regtest::{bootstrap_hashcover_electrs, generate},
};
use reckless_hashcover::{
    account::{open_account, MrAccount},
    keys::{hot_key, HotKey},
    policy::{account_path, compile_policy},
    qr::{new_qr_session, place_nonces, QrSession},
    AccountConfig, AnswerKind, Backup, Network, PolicyKey, PolicyPath, PolicySpec, QrAnswer,
    QrMessage,
};

mod node;

const ALICE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const MUSIG2: u32 = 1 << 7;
const NONCE_CACHE: u32 = 1 << 8;
const P2MR: u32 = 1 << 9;
const SHRINCS: u32 = 1 << 10;

type Peer = QrMusigPeer<
    RamStore<NoopBackend, [u8; 4], QrMusigPeerRecord>,
    RamStore<NoopBackend, String, WalletDescriptor>,
>;

fn bob_signer() -> HotSigner {
    HotSigner::new_from_mnemonics(bitcoin::Network::Regtest, BOB).expect("Bob")
}

/// Bob's QR device: bwk's QR peer, which answers GetKeys through this wrapper. With a
/// `proof`, the device signs only for a registered wallet, and hands that proof of
/// registration out, to be sent back with every request.
struct Device {
    peer: Peer,
    signer: HotSigner,
    proof: Option<Vec<u8>>,
    registered: BTreeSet<String>,
}

impl Device {
    fn handle(&mut self, request: Request) -> Response {
        if let Some(proof) = self.proof.clone() {
            if let Some(refusal) = self.unregistered(&request, &proof) {
                return refusal;
            }
        }
        let request::Body::GetKeys(keys) = &request.body else {
            let mut answer = self.peer.handle(request);
            if let (Some(proof), response::Body::Registration(registration)) =
                (&self.proof, &mut answer.body)
            {
                self.registered
                    .insert(registration.descriptor_alias.clone());
                registration.proof = Some(proof.clone());
            }
            return answer;
        };
        let keys = keys
            .keys
            .iter()
            .map(|path| {
                let path = RustBitcoin::from_ll_path(path);
                RustBitcoin::to_ll_xpub(&self.signer.xpub(&path).xkey)
            })
            .collect();
        Response {
            id: request.id,
            body: response::Body::Keys(response::Keys {
                keys,
                fingerprint: RustBitcoin::to_ll_fingerprint(&self.signer.fingerprint()),
                vendor: "bwk".into(),
                model: "QR peer".into(),
                version: response::FirmwareVersion {
                    major: 0,
                    minor: 1,
                    patch: 0,
                    flag: response::ReleaseFlag::Stable,
                },
                capabilities: self.peer.capabilities(),
            }),
        }
    }
}

impl Device {
    /// The refusal of a request naming a wallet not registered, or without its proof.
    fn unregistered(&self, request: &Request, proof: &[u8]) -> Option<Response> {
        let named: Vec<(&str, Option<&Vec<u8>>)> = match &request.body {
            request::Body::Sign(sign) => sign
                .descriptors
                .iter()
                .map(|descriptor| (descriptor.alias.as_str(), descriptor.proof.as_ref()))
                .collect(),
            request::Body::VerifyAddress(verify) => {
                vec![(verify.descriptor_alias.as_str(), verify.proof.as_ref())]
            }
            request::Body::IssueShrincsKeys(issue) => issue
                .descriptor
                .iter()
                .map(|descriptor| (descriptor.alias.as_str(), descriptor.proof.as_ref()))
                .collect(),
            _ => Vec::new(),
        };
        let error = named.into_iter().find_map(|(alias, sent)| {
            if !self.registered.contains(alias) {
                Some(response::Error::UnknownDescriptorAlias)
            } else if sent.map(Vec::as_slice) != Some(proof) {
                Some(response::Error::InvalidProof)
            } else {
                None
            }
        })?;
        Some(Response {
            id: request.id,
            body: response::Body::Error(response::ErrorBody {
                message_type: request.body.message_type(),
                error,
                message: "register the wallet".into(),
            }),
        })
    }
}

fn peer() -> Device {
    Device {
        peer: QrMusigPeer::from_store(
            bob_signer(),
            RamStore::empty(
                NoopBackend::new(),
                "sessions",
                |session_id| hex::encode(session_id),
                |record| Ok(encode_record(record)),
            ),
            RamStore::empty(
                NoopBackend::new(),
                "registry",
                |alias| alias.clone(),
                |descriptor| Ok(encode_registered(descriptor)),
            ),
        ),
        signer: bob_signer(),
        proof: None,
        registered: BTreeSet::new(),
    }
}

fn request_of(message: &QrMessage) -> Request {
    assert!(message.is_ok, "request: {}", message.error);
    match decode(&message.payload).expect("a BIP-377 message") {
        Message::Request(request) => request,
        Message::Response(_) => panic!("expected a request"),
    }
}

fn encoded(response: &Response) -> Vec<u8> {
    encode_response(response).expect("encode the answer")
}

/// The device answers `message`, its answer scanned back.
fn exchange(session: &mut QrSession, device: &mut Device, message: &QrMessage) -> QrAnswer {
    let answer = device.handle(request_of(message));
    session.answer(&encoded(&answer))
}

/// Bob's key and capabilities, read off his device.
fn bob_over_qr(session: &mut QrSession, device: &mut Device) -> (PolicyKey, u32) {
    let message = session.request_xpub();
    let answer = exchange(session, device, &message);
    assert!(answer.is_ok, "xpub answer: {}", answer.error);
    assert_eq!(answer.kind, AnswerKind::Xpub);
    (
        PolicyKey {
            fingerprint: answer.fingerprint,
            xpub: answer.xpub,
        },
        answer.capabilities,
    )
}

fn alice() -> Box<HotKey> {
    hot_key(Network::Regtest, ALICE)
}

/// Alice and Bob both sign, or Bob alone after 10 blocks.
fn spec(alice: PolicyKey, bob: PolicyKey) -> PolicySpec {
    PolicySpec {
        network: Network::Regtest,
        paths: vec![
            PolicyPath {
                fingerprints: vec![alice.fingerprint.clone(), bob.fingerprint.clone()],
                threshold: 2,
                relative_blocks: 0,
            },
            PolicyPath {
                fingerprints: vec![bob.fingerprint.clone()],
                threshold: 1,
                relative_blocks: 10,
            },
        ],
        keys: vec![alice, bob],
    }
}

fn policy_key(key: &HotKey) -> PolicyKey {
    let info = key.key_info();
    assert!(info.is_ok, "hot key: {}", info.error);
    PolicyKey {
        fingerprint: info.fingerprint,
        xpub: info.xpub,
    }
}

fn config(descriptor: &str, electrum: &str) -> AccountConfig {
    AccountConfig {
        id: "hashcover-qr-test".into(),
        network: Network::Regtest,
        descriptor: descriptor.into(),
        electrum: electrum.into(),
    }
}

/// Every key the account asks for: Alice's from her hot key, Bob's over QR, his device
/// answering only the first `prefix` keys of a range the first time.
#[allow(clippy::too_many_arguments)]
fn issue_all(
    account: &MrAccount,
    descriptor: &str,
    alice: &HotKey,
    bob: &str,
    session: &mut QrSession,
    device: &mut Device,
    capabilities: u32,
    prefix: usize,
) {
    let mut truncated = false;
    let mut rounds = 0;
    while let Some(request) = account.shrincs_requests().into_iter().next() {
        rounds += 1;
        assert!(rounds < 20, "the account keeps asking");
        let keys = if request.fingerprint == bob {
            let message = session.request_issuance(descriptor, "", &request, capabilities);
            let mut answer = device.handle(request_of(&message));
            if !truncated {
                let response::Body::ShrincsKeysIssued(issued) = &mut answer.body else {
                    panic!("expected issued keys, got {:?}", answer.body);
                };
                assert_eq!(
                    issued.keys.len() as u32,
                    request.end - request.start + 1,
                    "the device issues the range asked"
                );
                issued.keys.truncate(prefix);
                truncated = true;
            }
            let answer = session.answer(&encoded(&answer));
            assert!(answer.is_ok, "issuance answer: {}", answer.error);
            assert_eq!(answer.kind, AnswerKind::ShrincsKeys);
            answer.shrincs_keys
        } else {
            let issued = alice.issue_shrincs_keys(&request);
            assert!(issued.is_ok, "hot issuance: {}", issued.error);
            issued.keys
        };
        let count = keys.len() as u32;
        assert_eq!(account.accept_shrincs_keys(&request, &keys), "");
        if request.fingerprint == bob && count < request.end - request.start + 1 {
            let rest = account
                .shrincs_requests()
                .into_iter()
                .find(|next| next.fingerprint == bob && next.leg == request.leg)
                .expect("the rest of the range is asked again");
            assert_eq!(
                rest.start,
                request.start + count,
                "refilled past the prefix"
            );
        }
    }
}

#[test]
fn a_qr_signer_gives_its_key_and_its_capabilities() {
    let (mut session, mut device) = (new_qr_session(Network::Regtest), peer());
    let (key, capabilities) = bob_over_qr(&mut session, &mut device);
    let bob = bob_signer();
    let path = DerivationPath::from_str(&account_path(Network::Regtest)).expect("path");
    assert_eq!(key.fingerprint, bob.fingerprint().to_string());
    assert_eq!(key.xpub, bob.xpub(&path).xkey.to_string());
    assert_eq!(
        capabilities & (MUSIG2 | P2MR | SHRINCS),
        MUSIG2 | P2MR | SHRINCS
    );

    let first = session.request_xpub();
    let stale = encoded(&device.handle(request_of(&first)));
    let second = session.request_xpub();
    let fresh = encoded(&device.handle(request_of(&second)));
    assert!(
        !session.answer(&stale).is_ok,
        "an answer to an older request is refused"
    );
    assert!(!session.answer(&[0u8; 4]).is_ok, "garbage is no answer");
    assert!(
        session.answer(&fresh).is_ok,
        "the request stayed outstanding"
    );
    assert!(!session.answer(&fresh).is_ok, "answered once");
}

#[test]
fn a_qr_signer_issues_its_keys_a_prefix_at_a_time_and_verifies_an_address_with_them() {
    let (mut session, mut device) = (new_qr_session(Network::Regtest), peer());
    let (bob, capabilities) = bob_over_qr(&mut session, &mut device);
    let alice_key = alice();
    let descriptor = compile_policy(&spec(policy_key(&alice_key), bob.clone())).descriptor;
    let mut account = open_account(&config(&descriptor, ""), &[]);
    assert!(account.is_ok(), "open failed: {}", account.error());

    let request = account
        .shrincs_requests()
        .into_iter()
        .find(|r| r.fingerprint == bob.fingerprint);
    let refused = session.request_issuance(&descriptor, "", &request.expect("Bob's keys"), P2MR);
    assert!(!refused.is_ok, "a device without SHRINCS is never asked");

    issue_all(
        &account,
        &descriptor,
        &alice_key,
        &bob.fingerprint,
        &mut session,
        &mut device,
        capabilities,
        3,
    );
    let address = account.new_receive_address();
    assert!(address.is_ok, "reveal failed: {}", address.error);

    let message = session.request_verify(
        &descriptor,
        "",
        &address.path,
        &address.address,
        &address.shrincs_keys,
        capabilities,
    );
    let request::Body::VerifyAddress(verify) = &request_of(&message).body else {
        panic!("expected an Address Verification");
    };
    assert_eq!(
        verify.shrincs_keys.as_ref().map(Vec::len),
        Some(address.shrincs_keys.len()),
        "version 2, with the address's SHRINCS keys"
    );
    let answer = exchange(&mut session, &mut device, &message);
    assert!(answer.is_ok, "verify answer: {}", answer.error);
    assert_eq!(answer.kind, AnswerKind::AddressVerified);
    assert!(answer.verified, "the device derives the same address");

    let next = account.new_receive_address();
    assert!(next.is_ok, "reveal failed: {}", next.error);
    let swapped = session.request_verify(
        &descriptor,
        "",
        &address.path,
        &address.address,
        &next.shrincs_keys,
        capabilities,
    );
    let answer = exchange(&mut session, &mut device, &swapped);
    assert!(
        !(answer.is_ok && answer.verified),
        "an address is not verified with another address's keys"
    );

    let unsupported = session.request_verify(
        &descriptor,
        "",
        &next.path,
        &next.address,
        &next.shrincs_keys,
        P2MR,
    );
    assert!(
        !unsupported.is_ok,
        "a device without SHRINCS verifies no mr() address"
    );
    let malformed = session.request_verify(
        &descriptor,
        "",
        &next.path,
        &next.address,
        &["[73c5da0a/87'/1'/0'/0/0/0]00".to_string()],
        capabilities,
    );
    assert!(!malformed.is_ok, "a malformed SHRINCS key entry is refused");
}

/// A one-input PSBTv2, hex, for answers merged into it.
fn one_input_psbt() -> String {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let v0 = bitcoin::Psbt::from_unsigned_tx(tx).expect("PSBT");
    hex::encode(
        PsbtV2::from_bitcoin_psbt(v0)
            .expect("PSBTv2")
            .serialize()
            .expect("serialize"),
    )
}

/// A signatures-only answer of `signatures`, SHRINCS ones in input 0.
fn shrincs_answer(session: &mut QrSession, signatures: &[Vec<u8>]) -> QrAnswer {
    let message = session.request_sign("mr(pk(02aa))", "", &one_input_psbt(), P2MR, false, "");
    let id = request_of(&message).id;
    let entries = signatures
        .iter()
        .enumerate()
        .map(|(leaf, signature)| response::SignatureEntry::Shrincs {
            input_index: 0,
            key: ShrincsKey([7; 48]),
            tap_leaf_hash: [leaf as u8; 32],
            signature: signature.clone(),
        })
        .collect();
    session.answer(&encoded(&Response {
        id,
        body: response::Body::Signed(response::Signed::Signatures(entries)),
    }))
}

/// A SHRINCS signature of `len` bytes behind its indicator: 255 stateless, any other
/// value stateful.
fn shrincs_signature(indicator: u8, len: usize) -> Vec<u8> {
    let mut signature = vec![0x11; len];
    signature[0] = indicator;
    signature
}

#[test]
fn stateful_and_stateless_shrincs_signatures_merge() {
    let mut session = new_qr_session(Network::Regtest);
    let signed = shrincs_answer(
        &mut session,
        &[
            shrincs_signature(254, 548),
            shrincs_signature(0, 4619),
            shrincs_signature(255, 5777),
        ],
    );
    assert!(signed.is_ok, "merged: {}", signed.error);
    assert_eq!(signed.kind, AnswerKind::Signed);
    let merged = hex::decode(&signed.psbt).expect("hex");
    let original = hex::decode(one_input_psbt()).expect("hex");
    assert!(
        merged.len() > original.len() + 548 + 4619 + 5777,
        "the three signatures are in the PSBT"
    );
}

#[test]
fn a_signer_without_p2mr_or_musig2_is_never_asked_to_sign() {
    let mut session = new_qr_session(Network::Regtest);
    let psbt = one_input_psbt();
    assert!(
        !session
            .request_sign("mr(pk(02aa))", "", &psbt, SHRINCS, false, "")
            .is_ok
    );
    assert!(
        !session
            .request_sign("mr(pk(02aa))", "", &psbt, P2MR | SHRINCS, true, "")
            .is_ok
    );
    assert!(
        session
            .request_sign("mr(pk(02aa))", "", &psbt, P2MR | SHRINCS, false, "")
            .is_ok
    );
    assert!(
        session
            .request_sign("mr(pk(02aa))", "", &psbt, P2MR | MUSIG2, true, "")
            .is_ok
    );
}

#[test]
fn a_refusal_carries_the_device_code() {
    let mut session = new_qr_session(Network::Regtest);
    let id = request_of(&session.request_xpub()).id;
    let refused = session.answer(&encoded(&Response {
        id,
        body: response::Body::Error(response::ErrorBody {
            message_type: bip377::ll::MessageType::GetKeys,
            error: response::Error::UserDeclined,
            message: "declined".into(),
        }),
    }));
    assert!(!refused.is_ok && refused.refused);
    assert_eq!(refused.device_code, 0x01);
}

#[test]
fn a_signer_asking_for_registration_gets_the_wallet_registered_and_its_proof_back() {
    let (mut session, mut device) = (new_qr_session(Network::Regtest), peer());
    device.proof = Some(b"por".to_vec());
    let (bob, capabilities) = bob_over_qr(&mut session, &mut device);
    let descriptor = compile_policy(&spec(policy_key(&alice()), bob.clone())).descriptor;
    let account = open_account(&config(&descriptor, ""), &[]);
    assert!(account.is_ok(), "open failed: {}", account.error());
    let request = account
        .shrincs_requests()
        .into_iter()
        .find(|r| r.fingerprint == bob.fingerprint)
        .expect("Bob's keys");

    let issue = |session: &mut QrSession, device: &mut Device, proof: &str| {
        let message = session.request_issuance(&descriptor, proof, &request, capabilities);
        exchange(session, device, &message)
    };
    let unregistered = issue(&mut session, &mut device, "");
    assert!(!unregistered.is_ok && unregistered.refused);
    assert_eq!(unregistered.device_code, 0x04, "unknown descriptor alias");

    let message = session.request_register(&descriptor);
    let registered = exchange(&mut session, &mut device, &message);
    assert!(registered.is_ok, "registration: {}", registered.error);
    assert_eq!(registered.kind, AnswerKind::Registered);
    assert!(registered.registered);
    assert_eq!(registered.proof, hex::encode(b"por"));

    let wrong = issue(&mut session, &mut device, "00");
    assert!(!wrong.is_ok && wrong.refused);
    assert_eq!(wrong.device_code, 0x07, "invalid proof of registration");
    let issued = issue(&mut session, &mut device, &registered.proof);
    assert!(issued.is_ok, "issuance: {}", issued.error);
    assert_eq!(issued.kind, AnswerKind::ShrincsKeys);
}

#[test]
fn a_nonce_cache_signer_issues_a_session_for_its_musig_keys() {
    let (mut session, mut device) = (new_qr_session(Network::Regtest), peer());
    let (bob, capabilities) = bob_over_qr(&mut session, &mut device);
    assert_ne!(capabilities & NONCE_CACHE, 0, "the peer has a nonce cache");
    let descriptor = compile_policy(&spec(policy_key(&alice()), bob.clone())).descriptor;

    let refused = session.request_nonces(
        &descriptor,
        &bob.fingerprint,
        capabilities & !NONCE_CACHE,
        2,
    );
    assert!(
        !refused.is_ok,
        "a signer without a nonce cache is never asked"
    );
    let message = session.request_nonces(&descriptor, &bob.fingerprint, capabilities, 2);
    let request::Body::PrepareNonces(prepare) = &request_of(&message).body else {
        panic!("expected a Nonce Preparation");
    };
    assert_eq!(prepare.max_inputs, 2);
    let account = DerivationPath::from_str(&account_path(Network::Regtest)).expect("path");
    assert!(
        RustBitcoin::from_ll_path(&prepare.derivation_path)
            .as_ref()
            .starts_with(account.as_ref()),
        "Bob's key in the musig() expressions, under his account"
    );
    let prepared = exchange(&mut session, &mut device, &message);
    assert!(prepared.is_ok, "nonces: {}", prepared.error);
    assert_eq!(prepared.kind, AnswerKind::NoncesPrepared);
    assert!(!prepared.nonce_session.is_empty());

    let elsewhere = place_nonces(
        &descriptor,
        &one_input_psbt(),
        &bob.fingerprint,
        &prepared.nonce_session,
    );
    assert!(
        !elsewhere.is_ok,
        "no nonce placed in a spend with no musig() signature of Bob"
    );
    let other = place_nonces(
        &descriptor,
        &one_input_psbt(),
        "00000000",
        &prepared.nonce_session,
    );
    assert!(!other.is_ok, "a session places only its signer's nonces");
}

/// One signing round: Alice's hot key, then Bob's device over QR.
fn round(
    psbt: String,
    descriptor: &str,
    alice: &HotKey,
    session: &mut QrSession,
    device: &mut Device,
    capabilities: u32,
    musig: bool,
) -> String {
    let signed = alice.sign(descriptor, &psbt);
    assert!(signed.is_ok, "Alice: {}", signed.error);
    let message = session.request_sign(descriptor, "", &signed.psbt, capabilities, musig, "");
    let answer = exchange(session, device, &message);
    assert!(answer.is_ok, "Bob over QR: {}", answer.error);
    assert_eq!(answer.kind, AnswerKind::Signed);
    answer.psbt
}

enum Rounds {
    /// Bob's nonces from a nonce cache session, he signs in one exchange.
    Cached,
    /// The two MuSig2 rounds.
    Two,
    /// A leaf without musig().
    One,
}

/// The musig() leaf signed with Bob's nonces issued ahead in a nonce cache session:
/// Alice's two rounds in-process, Bob's one exchange. The session is then used up.
fn cached_spend(
    psbt: String,
    descriptor: &str,
    alice: &HotKey,
    bob: &str,
    session: &mut QrSession,
    device: &mut Device,
    capabilities: u32,
) -> String {
    let message = session.request_nonces(descriptor, bob, capabilities, 1);
    let prepared = exchange(session, device, &message);
    assert!(prepared.is_ok, "nonces: {}", prepared.error);
    let nonces = alice.sign(descriptor, &psbt);
    assert!(nonces.is_ok, "Alice's nonces: {}", nonces.error);
    let placed = place_nonces(descriptor, &nonces.psbt, bob, &prepared.nonce_session);
    assert!(placed.is_ok, "Bob's nonces: {}", placed.error);
    let partial = alice.sign(descriptor, &placed.psbt);
    assert!(partial.is_ok, "Alice's signature: {}", partial.error);
    let message = session.request_sign(
        descriptor,
        "",
        &partial.psbt,
        capabilities,
        true,
        &prepared.nonce_session,
    );
    let signed = exchange(session, device, &message);
    assert!(signed.is_ok, "Bob in one exchange: {}", signed.error);
    assert_eq!(signed.kind, AnswerKind::Signed);

    let again = session.request_sign(
        descriptor,
        "",
        &partial.psbt,
        capabilities,
        true,
        &prepared.nonce_session,
    );
    let reused = exchange(session, device, &again);
    assert!(!reused.is_ok && reused.refused);
    assert_eq!(reused.device_code, 0x0c, "the session is used up");
    signed.psbt
}

#[test]
#[ignore = "needs HASHCOVER_BITCOIND, a bitcoind of the hashcover fork"]
fn a_qr_signer_spends_the_musig_leaf_and_each_backup_on_the_hashcover_node() {
    let (url, port, _electrsd, bitcoind) = bootstrap_hashcover_electrs();
    let (mut session, mut device) = (new_qr_session(Network::Regtest), peer());
    let (bob, capabilities) = bob_over_qr(&mut session, &mut device);
    let alice_key = alice();
    let descriptor = compile_policy(&spec(policy_key(&alice_key), bob.clone())).descriptor;
    let mut account = open_account(&config(&descriptor, &format!("{url}:{port}")), &[]);
    assert!(account.is_ok(), "open failed: {}", account.error());
    issue_all(
        &account,
        &descriptor,
        &alice_key,
        &bob.fingerprint,
        &mut session,
        &mut device,
        capabilities,
        5,
    );

    let client = &bitcoind.client;
    let sink = client
        .get_new_address(None, None)
        .expect("node address")
        .assume_checked();
    // The musig() leaf, MrSpend::Cheapest, on a nonce cache session of Bob's, then in
    // two rounds, its nonces then its partial signatures, then each backup.
    let spends = [
        (-1, Backup::None, Rounds::Cached),
        (-1, Backup::None, Rounds::Two),
        (2, Backup::MusigFails, Rounds::One),
        (3, Backup::Secp256k1Broken, Rounds::Two),
        (4, Backup::Both, Rounds::One),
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

        let spend = account.prepare_spend(&sink.to_string(), 50_000, 2_000, path);
        assert!(spend.is_ok, "{backup:?}: {}", spend.error);
        let mut psbt = spend.psbt;
        match rounds {
            Rounds::Cached => {
                psbt = cached_spend(
                    psbt,
                    &descriptor,
                    &alice_key,
                    &bob.fingerprint,
                    &mut session,
                    &mut device,
                    capabilities,
                );
            }
            Rounds::Two | Rounds::One => {
                let musig = matches!(rounds, Rounds::Two);
                for _ in 0..if musig { 2 } else { 1 } {
                    psbt = round(
                        psbt,
                        &descriptor,
                        &alice_key,
                        &mut session,
                        &mut device,
                        capabilities,
                        musig,
                    );
                }
            }
        }
        let sent = account.finalize_and_broadcast(&psbt);
        assert!(sent.is_ok, "{backup:?} broadcast: {}", sent.error);
        generate(&bitcoind, 1);
        assert!(
            node::holds_confirmed(&mut account, &sent.txid),
            "the spend is seen, its change confirmed"
        );
    }
    assert_eq!(account.close(), "");
}
