//! The creator's policy compiled to mr() by bwk-bup, and read back for its review.

use std::str::FromStr;

use bitcoin::{
    bip32::{DerivationPath, Fingerprint, Xpub},
    relative, NetworkKind,
};
use bwk::bwk_descriptor::{descriptor::Descriptor, musig::musig_descriptor_to_string};
use bwk_bup::{
    infer_policy_type, Bip87Account, KeyType, Locktime, OXpub, Output, Path, Policy, PolicyError,
    Semantic, TapPosition,
};

use crate::ffi::{Backup, Network, PolicyKey, PolicyPath, PolicyResult, PolicySpec, ReviewPath};

/// The BIP-87 account path of the keys of a policy on `network`, `m/87'/coin'/0'`.
pub fn account_path(network: Network) -> String {
    let kind = NetworkKind::from(bitcoin::Network::from(network));
    format!("m/{}", bwk_bup::key_role::bip87_account_path(kind, 0))
}

pub fn compile_policy(spec: &PolicySpec) -> PolicyResult {
    match compile(spec) {
        Ok(descriptor) => match review(&descriptor) {
            Ok(paths) => PolicyResult {
                is_ok: true,
                error: String::new(),
                descriptor,
                paths,
            },
            Err(error) => failed(error),
        },
        Err(error) => failed(error),
    }
}

pub fn review_policy(descriptor: &str) -> PolicyResult {
    match review(descriptor) {
        Ok(paths) => PolicyResult {
            is_ok: true,
            error: String::new(),
            descriptor: descriptor.to_string(),
            paths,
        },
        Err(error) => failed(error),
    }
}

fn failed(error: String) -> PolicyResult {
    PolicyResult {
        is_ok: false,
        error,
        descriptor: String::new(),
        paths: Vec::new(),
    }
}

fn compile(spec: &PolicySpec) -> Result<String, String> {
    if spec.paths.is_empty() {
        return Err("a policy needs a spend path".into());
    }
    let account =
        DerivationPath::from_str(&account_path(spec.network)).map_err(|e| e.to_string())?;
    let paths = spec
        .paths
        .iter()
        .enumerate()
        .map(|(index, path)| to_path(spec, path, index, &account))
        .collect::<Result<Vec<_>, _>>()?;
    let policy_type = infer_policy_type(&paths);
    let mut policy = Policy::new(paths, policy_type).map_err(|e| e.to_string())?;
    let descriptor = policy.compile().map_err(|e| e.to_string())?;
    Ok(musig_descriptor_to_string(descriptor, false))
}

/// Path `index` of the spec: the first one under the keys' Internal role, the others
/// under their Safety Net role, so a key in several paths never repeats.
fn to_path(
    spec: &PolicySpec,
    path: &PolicyPath,
    index: usize,
    account: &DerivationPath,
) -> Result<Path, String> {
    let (key_type, occurrence) = match index {
        0 => (KeyType::Internal, 0),
        _ => (KeyType::SafetyNet, index as u32 - 1),
    };
    let keys = path
        .fingerprints
        .iter()
        .map(|fingerprint| {
            let key = spec
                .keys
                .iter()
                .find(|key| &key.fingerprint == fingerprint)
                .ok_or_else(|| format!("key {fingerprint} is not in the policy"))?;
            role_key(key, account, key_type, occurrence)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let threshold = path.threshold as usize;
    let semantic = match keys.len() {
        0 => return Err(format!("spend path {} has no key", index + 1)),
        1 if threshold == 1 => Semantic::Single(keys[0].clone()),
        _ => Semantic::Multi { keys, threshold },
    };
    semantic
        .validate()
        .map_err(|e| PolicyError::from(e).to_string())?;
    let locktime = match path.relative_blocks {
        0 => Locktime::None,
        blocks => u16::try_from(blocks)
            .map(|blocks| Locktime::Relative(relative::LockTime::from_height(blocks)))
            .map_err(|_| format!("a timelock is at most {} blocks", u16::MAX))?,
    };
    Ok(Path::new(semantic, locktime, TapPosition::TapTree(vec![])))
}

fn role_key(
    key: &PolicyKey,
    account: &DerivationPath,
    key_type: KeyType,
    occurrence: u32,
) -> Result<OXpub, String> {
    let fingerprint = Fingerprint::from_str(&key.fingerprint)
        .map_err(|e| format!("invalid fingerprint {}: {e}", key.fingerprint))?;
    let xpub = Xpub::from_str(&key.xpub)
        .map_err(|e| format!("invalid xpub for key {fingerprint}: {e}"))?;
    Bip87Account::new(fingerprint, account.clone(), xpub)
        .and_then(|account| account.role_key(key_type, occurrence))
        .map_err(|e| format!("key {fingerprint}: {e}"))
}

fn review(descriptor: &str) -> Result<Vec<ReviewPath>, String> {
    let parsed = Descriptor::from_str(descriptor)
        .and_then(Descriptor::into_miniscript)
        .map_err(|e| e.to_string())?;
    let policy = Policy::from_descriptor(&parsed).map_err(|e| e.to_string())?;
    if !matches!(policy.output(), Output::Mr) {
        return Err("not an mr() descriptor".into());
    }
    Ok(policy.paths().iter().map(review_path).collect())
}

fn review_path(path: &Path) -> ReviewPath {
    let (backup, base) = match path.semantic() {
        Semantic::MultisigBackup(base) => (Backup::MusigFails, base.as_ref()),
        Semantic::PqBackup(base) => (Backup::Secp256k1Broken, base.as_ref()),
        Semantic::PqMultisigBackup(base) => (Backup::Both, base.as_ref()),
        semantic => (Backup::None, semantic),
    };
    let relative_blocks = match path.locktime() {
        Locktime::Relative(lock) => lock.to_consensus_u32(),
        _ => 0,
    };
    ReviewPath {
        backup,
        threshold: base.sig_count().unwrap_or(0) as u32,
        fingerprints: base
            .keys()
            .filter_map(|key| key.origin.as_ref().map(|(fp, _)| fp.to_string()))
            .collect(),
        relative_blocks,
        leaf_count: path.leaf_count() as u32,
    }
}

impl From<Network> for bitcoin::Network {
    fn from(network: Network) -> Self {
        match network {
            Network::Bitcoin => bitcoin::Network::Bitcoin,
            Network::Testnet => bitcoin::Network::Testnet,
            Network::Signet => bitcoin::Network::Signet,
            Network::Regtest => bitcoin::Network::Regtest,
            // SAFETY: Network is the CXX enum with these four variants.
            _ => unreachable!("CXX enum type safety guarantees no other variants exist"),
        }
    }
}
