//! The hashcover plugin's Rust side: mr() policies compiled by bwk-bup, mr() accounts
//! run by bwk, the plugin's own signers (BIP-377 over QR first, its hot keys second)
//! and the camera that scans their answers, bridged to the plugin's C++ with CXX.
//! Nothing of it crosses the plugin boundary: the host only ever sees the plugin's Qt
//! interfaces.

pub mod account;
pub mod keys;
pub mod policy;
pub mod qr;
pub mod scan;
pub mod store;

use account::{open_account, MrAccount};
use keys::{generate_mnemonic, hot_key, HotKey};
use policy::{account_path, compile_policy, review_policy};
use qr::{new_qr_session, place_nonces, QrSession};
use scan::{bbqr_scanner_new, camera_list, camera_open, BbqrScanner, CameraHandle};

pub use ffi::{
    AccountConfig, AccountEvent, AnswerKind, Backup, Balance, CoinRow, EventKind, Finalized,
    IssuedKeys, KeyInfo, Network, PolicyKey, PolicyPath, PolicyResult, PolicySpec, QrAnswer,
    QrMessage, ReceiveAddress, ReviewPath, ShrincsRequest, Signed, Spend, StoreFile,
};

#[cxx::bridge(namespace = "hashcover")]
mod ffi {
    #[derive(Debug, Clone, Copy)]
    enum Network {
        Bitcoin,
        Testnet,
        Signet,
        Regtest,
    }

    /// A key of a policy: its fingerprint and its xpub at account_path().
    #[derive(Debug, Clone)]
    struct PolicyKey {
        fingerprint: String,
        xpub: String,
    }

    /// A spend path: `threshold` of the keys `fingerprints`, after `relative_blocks`
    /// blocks, 0 for none.
    #[derive(Debug, Clone)]
    struct PolicyPath {
        fingerprints: Vec<String>,
        threshold: u32,
        relative_blocks: u32,
    }

    /// The creator's policy: its keys and its paths, the first one the primary path.
    #[derive(Debug, Clone)]
    struct PolicySpec {
        network: Network,
        keys: Vec<PolicyKey>,
        paths: Vec<PolicyPath>,
    }

    /// The backup bwk-bup adds to each path of an mr() policy.
    #[derive(Debug, Clone, Copy)]
    enum Backup {
        /// One of the policy's own paths.
        None,
        /// Plain signatures of the same keys, for when MuSig2 sessions fail.
        MusigFails,
        /// The same leaves under each key's SHRINCS key, for when secp256k1 is broken.
        Secp256k1Broken,
        /// Plain signatures under each key's SHRINCS key.
        Both,
    }

    /// A path of an mr() policy, a backup one described by its base path.
    #[derive(Debug, Clone)]
    struct ReviewPath {
        backup: Backup,
        threshold: u32,
        fingerprints: Vec<String>,
        relative_blocks: u32,
        leaf_count: u32,
    }

    #[derive(Debug, Clone)]
    struct PolicyResult {
        is_ok: bool,
        error: String,
        descriptor: String,
        paths: Vec<ReviewPath>,
    }

    /// One file of an account's bwk stores, as the plugin storage keeps it.
    #[derive(Debug, Clone)]
    struct StoreFile {
        name: String,
        data: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    struct AccountConfig {
        id: String,
        network: Network,
        descriptor: String,
        /// `host:port`, `ssl://host:port` or `tcp://host:port`.
        electrum: String,
    }

    #[derive(Debug, Clone, Copy)]
    enum EventKind {
        CoinsChanged,
        /// The signers must issue SHRINCS keys: see shrincs_requests().
        KeysNeeded,
        Connected,
        Disconnected,
        Error,
    }

    #[derive(Debug, Clone)]
    struct AccountEvent {
        kind: EventKind,
        message: String,
    }

    #[derive(Debug, Clone)]
    struct Balance {
        confirmed: u64,
        unconfirmed: u64,
    }

    #[derive(Debug, Clone)]
    struct CoinRow {
        outpoint: String,
        value: u64,
        /// 0 while unconfirmed.
        height: u32,
        spent: bool,
    }

    /// The SHRINCS keys of children `start` to `end` of `path`/`leg` the key
    /// `fingerprint` is asked for (bwk `ShrincsIssuance`).
    #[derive(Debug, Clone)]
    struct ShrincsRequest {
        fingerprint: String,
        path: String,
        leg: u32,
        start: u32,
        end: u32,
    }

    #[derive(Debug, Clone)]
    struct ReceiveAddress {
        is_ok: bool,
        error: String,
        address: String,
        /// The address's derivation in the descriptor, `0/<index>`.
        path: String,
        /// The address's SHRINCS keys, `[fingerprint/path]hex`, for a device to verify it.
        shrincs_keys: Vec<String>,
        /// When `is_ok` is false: its SHRINCS keys are not issued yet.
        keys_missing: bool,
    }

    #[derive(Debug, Clone)]
    struct Spend {
        is_ok: bool,
        error: String,
        /// The unsigned PSBTv2, hex.
        psbt: String,
        fee: u64,
    }

    #[derive(Debug, Clone)]
    struct Finalized {
        is_ok: bool,
        error: String,
        /// Not every input is signed yet: `psbt` goes back to the signers.
        incomplete: bool,
        txid: String,
    }

    #[derive(Debug, Clone)]
    struct KeyInfo {
        is_ok: bool,
        error: String,
        fingerprint: String,
        /// At account_path().
        xpub: String,
    }

    #[derive(Debug, Clone)]
    struct IssuedKeys {
        is_ok: bool,
        error: String,
        /// 48 bytes each, hex.
        keys: Vec<String>,
    }

    #[derive(Debug, Clone)]
    struct Signed {
        is_ok: bool,
        error: String,
        /// The PSBTv2 with the signer's signatures, or nonces in a first MuSig2 round, hex.
        psbt: String,
    }

    /// A BIP-377 request, to show in BBQR.
    #[derive(Debug, Clone)]
    struct QrMessage {
        is_ok: bool,
        error: String,
        payload: Vec<u8>,
    }

    #[derive(Debug, Clone, Copy)]
    enum AnswerKind {
        None,
        Xpub,
        ShrincsKeys,
        AddressVerified,
        Signed,
        Registered,
        NoncesPrepared,
    }

    /// A QR signer's answer to the request outstanding.
    #[derive(Debug, Clone)]
    struct QrAnswer {
        is_ok: bool,
        error: String,
        /// The signer refused with its BIP-377 error `device_code`.
        refused: bool,
        device_code: u8,
        kind: AnswerKind,
        /// Xpub: the signer's fingerprint, its key at `path` and what it supports.
        fingerprint: String,
        xpub: String,
        path: String,
        capabilities: u32,
        vendor: String,
        model: String,
        /// ShrincsKeys: from the start of the range, possibly fewer than asked, hex.
        shrincs_keys: Vec<String>,
        /// AddressVerified: the signer derived the same address.
        verified: bool,
        /// Signed: the PSBTv2 sent with the signer's entries merged in, hex.
        psbt: String,
        /// Registered: the signer registered the wallet, with its proof of registration,
        /// hex, empty when it issued none.
        registered: bool,
        proof: String,
        /// NoncesPrepared: the nonce cache session the signer issued, for
        /// place_nonces() and request_sign(), hex.
        nonce_session: String,
    }

    #[derive(Debug, Clone)]
    struct CameraListResult {
        is_ok: bool,
        error: String,
        names: Vec<String>,
        /// Parallel to `names`: the id camera_open() takes.
        ids: Vec<String>,
    }

    /// RGB888, the centered square of the captured frame.
    #[derive(Debug, Clone)]
    struct CameraFrameResult {
        is_ok: bool,
        error: String,
        data: Vec<u8>,
        width: u32,
        height: u32,
        /// Monotonic: repaint only when it changes.
        seq: u64,
    }

    /// What a camera frame gave a BBQR scan.
    #[derive(Debug, Clone)]
    struct BbqrScan {
        is_ok: bool,
        error: String,
        /// A payload completed by this frame.
        complete: bool,
        payload: Vec<u8>,
        seen: u32,
        total: u32,
    }

    extern "Rust" {
        type HotKey;
        type QrSession;
        type CameraHandle;
        type BbqrScanner;

        fn generate_mnemonic() -> String;
        fn hot_key(network: Network, mnemonic: &str) -> Box<HotKey>;
        fn key_info(self: &HotKey) -> KeyInfo;
        fn issue_shrincs_keys(self: &HotKey, request: &ShrincsRequest) -> IssuedKeys;
        fn sign(self: &HotKey, descriptor: &str, psbt: &str) -> Signed;

        fn new_qr_session(network: Network) -> Box<QrSession>;
        fn request_xpub(self: &mut QrSession) -> QrMessage;
        fn request_register(self: &mut QrSession, descriptor: &str) -> QrMessage;
        fn request_issuance(
            self: &mut QrSession,
            descriptor: &str,
            proof: &str,
            request: &ShrincsRequest,
            capabilities: u32,
        ) -> QrMessage;
        fn request_verify(
            self: &mut QrSession,
            descriptor: &str,
            proof: &str,
            path: &str,
            address: &str,
            shrincs_keys: &[String],
            capabilities: u32,
        ) -> QrMessage;
        fn request_nonces(
            self: &mut QrSession,
            descriptor: &str,
            fingerprint: &str,
            capabilities: u32,
            max_inputs: u32,
        ) -> QrMessage;
        fn place_nonces(
            descriptor: &str,
            psbt: &str,
            fingerprint: &str,
            nonce_session: &str,
        ) -> Signed;
        fn request_sign(
            self: &mut QrSession,
            descriptor: &str,
            proof: &str,
            psbt: &str,
            capabilities: u32,
            musig: bool,
            nonce_session: &str,
        ) -> QrMessage;
        fn answer(self: &mut QrSession, payload: &[u8]) -> QrAnswer;

        /// Blocks on macOS until the user answered the camera permission dialog.
        fn camera_list() -> CameraListResult;
        /// Lists the cameras again: call from a worker thread, never the GUI thread.
        fn camera_open(id: &str) -> Box<CameraHandle>;
        fn is_ok(self: &CameraHandle) -> bool;
        fn get_error(self: &CameraHandle) -> String;
        fn frame(self: &CameraHandle) -> CameraFrameResult;
        fn failure(self: &CameraHandle) -> String;
        fn bbqr_scanner_new() -> Box<BbqrScanner>;
        fn scan(self: &mut BbqrScanner, rgb: &[u8], width: u32, height: u32) -> BbqrScan;
        fn reset(self: &mut BbqrScanner);
    }

    extern "Rust" {
        type MrAccount;

        fn account_path(network: Network) -> String;
        fn compile_policy(spec: &PolicySpec) -> PolicyResult;
        fn review_policy(descriptor: &str) -> PolicyResult;

        /// Opens the mr() account of `config` over the stores `files`, connecting to
        /// its Electrum server. Check is_ok().
        fn open_account(config: &AccountConfig, files: &[StoreFile]) -> Box<MrAccount>;
        fn is_ok(self: &MrAccount) -> bool;
        fn error(self: &MrAccount) -> String;
        /// The events since the last call. Never blocks.
        fn poll(self: &mut MrAccount) -> Vec<AccountEvent>;
        /// The store files changed since the last call, to write.
        fn changed_files(self: &MrAccount) -> Vec<StoreFile>;
        fn balance(self: &MrAccount) -> Balance;
        fn coins(self: &MrAccount) -> Vec<CoinRow>;
        fn shrincs_requests(self: &MrAccount) -> Vec<ShrincsRequest>;
        /// Merges the keys, hex, a signer issued for `request`. Empty on success.
        fn accept_shrincs_keys(
            self: &MrAccount,
            request: &ShrincsRequest,
            keys: &[String],
        ) -> String;
        fn new_receive_address(self: &mut MrAccount) -> ReceiveAddress;
        /// The account's paths, own and backup ones, in spend_path order.
        fn spend_paths(self: &MrAccount) -> Vec<ReviewPath>;
        /// A PSBT paying `amount` sat to `address` at `feerate` milli-sat/vB, spending
        /// through the leaves of path `path`, the cheapest leaf of each input when
        /// negative.
        fn prepare_spend(
            self: &MrAccount,
            address: &str,
            amount: u64,
            feerate: u64,
            path: i32,
        ) -> Spend;
        /// Finalizes the signed PSBTv2 `psbt` and broadcasts it.
        fn finalize_and_broadcast(self: &MrAccount, psbt: &str) -> Finalized;
        /// Stops the account's threads, its stores flushed to changed_files().
        fn close(self: &mut MrAccount) -> String;
    }
}
