//! The hashcover plugin's Rust side: mr() policies compiled by bwk-bup and mr() accounts
//! run by bwk, bridged to the plugin's C++ with CXX. Nothing of it crosses the plugin
//! boundary: the host only ever sees the plugin's Qt interfaces.

pub mod account;
pub mod policy;
pub mod store;

use account::{open_account, MrAccount};
use policy::{account_path, compile_policy, review_policy};

pub use ffi::{
    AccountConfig, AccountEvent, Backup, Balance, CoinRow, EventKind, Finalized, Network,
    PolicyKey, PolicyPath, PolicyResult, PolicySpec, ReceiveAddress, ReviewPath, ShrincsRequest,
    Spend, StoreFile,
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
