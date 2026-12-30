//! The spend paths of a descriptor, lifted from its miniscript as Liana does: each one a
//! threshold of keys, spendable at once or after one timelock in blocks.

use std::collections::BTreeSet;

use bitcoin::{absolute, bip32::Fingerprint, relative, Transaction};
use bwk::{
    bwk_descriptor::{
        spend::Locks,
        wallet::{WalletDescriptor, WalletKey},
    },
    bwk_tx::bwk_psbt::taproot::is_partial_tap_tree,
    miniscript::{
        policy::{semantic::Policy, Liftable},
        Descriptor, DescriptorPublicKey, Miniscript, ScriptContext,
    },
};

const UNREADABLE: &str = "its policy is not a list of spend paths, each a threshold of keys \
                          with at most one timelock in blocks";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiftedPath {
    /// Every cosigner of a musig() key is one of them.
    pub(crate) keys: Vec<DescriptorPublicKey>,
    pub(crate) threshold: u32,
    /// `older()` blocks, 0 for none.
    pub(crate) relative: u32,
    /// `after()` height, 0 for none.
    pub(crate) absolute: u32,
}

impl LiftedPath {
    /// The threshold `k` of `keys`, with no timelock.
    fn of_keys(k: usize, keys: &[WalletKey]) -> Self {
        let plain: Vec<_> = keys
            .iter()
            .flat_map(WalletKey::plain_keys)
            .cloned()
            .collect();
        // A musig() key takes all its cosigners: their count is a threshold only when every
        // key signs. Asking for all of them never announces too few.
        let threshold = if k == keys.len() || keys.iter().any(WalletKey::is_musig) {
            plain.len()
        } else {
            k
        };
        Self {
            keys: plain,
            threshold: threshold as u32,
            relative: 0,
            absolute: 0,
        }
    }

    /// The master fingerprints of its keys, each one once.
    pub(crate) fn fingerprints(&self) -> Vec<Fingerprint> {
        let mut seen = BTreeSet::new();
        self.keys
            .iter()
            .map(DescriptorPublicKey::master_fingerprint)
            .filter(|fingerprint| seen.insert(*fingerprint))
            .collect()
    }

    /// The signers it needs: a signer holding several of its keys counts once.
    pub(crate) fn signers_required(&self) -> u32 {
        self.threshold.min(self.fingerprints().len() as u32)
    }

    pub(crate) fn locks(&self) -> Result<Locks, String> {
        locks(self.relative, self.absolute)
    }

    fn has_key(&self, (fingerprint, path): &bitcoin::bip32::KeySource) -> bool {
        let steps: &[_] = path.as_ref();
        // Without the address index.
        let Some((_, branch)) = steps.split_last() else {
            return false;
        };
        self.keys.iter().any(|key| {
            key.master_fingerprint() == *fingerprint
                && key
                    .full_derivation_paths()
                    .iter()
                    .any(|path| AsRef::<[_]>::as_ref(path) == branch)
        })
    }
}

/// The timelocks of a path: `relative` blocks and the height `absolute`, 0 for none.
pub(crate) fn locks(relative: u32, absolute: u32) -> Result<Locks, String> {
    let relative = match relative {
        0 => None,
        blocks => Some(relative::LockTime::from_height(
            u16::try_from(blocks).map_err(|e| format!("Invalid timelock {blocks}: {e}"))?,
        )),
    };
    let absolute = match absolute {
        0 => None,
        height => Some(
            absolute::LockTime::from_height(height)
                .map_err(|e| format!("Invalid timelock {height}: {e}"))?,
        ),
    };
    Ok(Locks { absolute, relative })
}

fn all_keys(policies: &[&Policy<WalletKey>]) -> Option<Vec<WalletKey>> {
    policies
        .iter()
        .map(|policy| match policy {
            Policy::Key(key) => Some(key.clone()),
            _ => None,
        })
        .collect()
}

/// Reads one path out of a normalized policy: keys, a threshold of keys, or either one and a
/// timelock. An "and" of keys is flattened together with its timelock.
fn read_path(policy: &Policy<WalletKey>) -> Option<LiftedPath> {
    let thresh = match policy {
        Policy::Key(key) => return Some(LiftedPath::of_keys(1, std::slice::from_ref(key))),
        Policy::Thresh(thresh) => thresh,
        _ => return None,
    };
    let subs: Vec<_> = thresh.iter().map(AsRef::as_ref).collect();
    if let Some(keys) = all_keys(&subs) {
        return Some(LiftedPath::of_keys(thresh.k(), &keys));
    }
    if thresh.k() != subs.len() {
        return None;
    }
    let (timelocks, signing): (Vec<_>, Vec<_>) = subs
        .into_iter()
        .partition(|sub| matches!(sub, Policy::Older(_) | Policy::After(_)));
    let mut path = match signing.as_slice() {
        [one] => read_path(one).filter(|path| path.relative == 0 && path.absolute == 0)?,
        several => LiftedPath::of_keys(several.len(), &all_keys(several)?),
    };
    match timelocks.as_slice() {
        [Policy::Older(lock)] => match relative::LockTime::from(*lock) {
            relative::LockTime::Blocks(blocks) => path.relative = u32::from(blocks.value()),
            relative::LockTime::Time(_) => return None,
        },
        [Policy::After(lock)] => match absolute::LockTime::from(*lock) {
            absolute::LockTime::Blocks(height) => path.absolute = height.to_consensus_u32(),
            absolute::LockTime::Seconds(_) => return None,
        },
        _ => return None,
    }
    Some(path)
}

/// The path `script` alone gives, `None` when it is not one.
pub(crate) fn script_path<Ctx: ScriptContext>(
    script: &Miniscript<WalletKey, Ctx>,
) -> Option<LiftedPath> {
    read_path(&script.lift().ok()?.normalized())
}

/// The paths of a policy that is one of several, those without timelock first. Keys that sign
/// alone are one path, a 1-of-N, as the lift does not tell them apart from it.
fn read_paths(policy: &Policy<WalletKey>) -> Option<Vec<LiftedPath>> {
    let thresh = match policy {
        Policy::Thresh(thresh) if thresh.k() == 1 => thresh,
        _ => return Some(vec![read_path(policy)?]),
    };
    let (keys, others): (Vec<_>, Vec<_>) = thresh
        .iter()
        .map(AsRef::as_ref)
        .partition(|sub| matches!(sub, Policy::Key(_)));
    let mut paths = others
        .into_iter()
        .map(read_path)
        .collect::<Option<Vec<_>>>()?;
    let keys = all_keys(&keys)?;
    if !keys.is_empty() {
        paths.insert(0, LiftedPath::of_keys(1, &keys));
    }
    paths.sort_by_key(|path| (path.absolute, path.relative));
    Some(paths)
}

/// Every spend path of `descriptor`: for a tr() the internal key, spendable or not, then each
/// leaf in depth-first order.
pub(crate) fn lift_paths(descriptor: &WalletDescriptor) -> Result<Vec<LiftedPath>, String> {
    let Descriptor::Tr(tr) = descriptor else {
        let policy = descriptor.lift().map_err(|e| e.to_string())?.normalized();
        return read_paths(&policy).ok_or_else(|| UNREADABLE.to_string());
    };
    let internal = LiftedPath::of_keys(1, std::slice::from_ref(tr.internal_key()));
    std::iter::once(Some(internal))
        .chain(tr.iter_scripts().map(|(_, script)| script_path(script)))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| UNREADABLE.to_string())
}

/// Whether `tx` carries exactly these timelocks.
fn carries(tx: &Transaction, relative: u32, absolute: u32) -> bool {
    let Ok(locks) = locks(relative, absolute) else {
        return false;
    };
    let sequences = tx.input.iter().all(|input| match locks.relative {
        Some(lock) => input.sequence.to_relative_lock_time() == Some(lock),
        None => !input.sequence.is_final(),
    });
    sequences && locks.absolute.is_none_or(|lock| tx.lock_time == lock)
}

/// The ones of `paths` that `tx` was made for, `timelocks` giving their older() and after():
/// those whose timelock it carries, else those without one.
pub(crate) fn paths_of_tx<T>(
    tx: &Transaction,
    paths: Vec<T>,
    timelocks: impl Fn(&T) -> (u32, u32),
) -> Vec<T> {
    let (free, locked): (Vec<_>, Vec<_>) = paths
        .into_iter()
        .partition(|path| timelocks(path) == (0, 0));
    let carried: Vec<_> = locked
        .into_iter()
        .filter(|path| {
            let (relative, absolute) = timelocks(path);
            carries(tx, relative, absolute)
        })
        .collect();
    if carried.is_empty() {
        free
    } else {
        carried
    }
}

/// Keeps in every input of `psbt` only the key origins that sign the path its transaction was
/// made for: a BitBox signs with the first key of its own it finds in an input.
pub(crate) fn keep_path_origins(
    psbt: &mut bitcoin::Psbt,
    descriptor: &WalletDescriptor,
) -> Result<(), String> {
    let paths = paths_of_tx(&psbt.unsigned_tx, lift_paths(descriptor)?, |path| {
        (path.relative, path.absolute)
    });
    let signs = |source: &bitcoin::bip32::KeySource| paths.iter().any(|path| path.has_key(source));
    for input in &mut psbt.inputs {
        let leaf_only = is_partial_tap_tree(input);
        let internal_key = input
            .tap_internal_key
            .filter(|_| input.tap_scripts.is_empty());
        input.bip32_derivation.retain(|_, source| signs(source));
        input.tap_key_origins.retain(|key, (leaves, source)| {
            signs(source)
                && (!leaf_only || !leaves.is_empty())
                && internal_key.is_none_or(|internal| internal == *key)
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime,
        bip32::{Xpriv, Xpub},
        secp256k1::Secp256k1,
        transaction::Version,
        Network, Sequence, Transaction, TxIn,
    };
    use bwk::bwk_descriptor::{musig::parse_musig_descriptor, wallet::WalletDescriptor};

    use crate::spend_paths::{lift_paths, paths_of_tx, LiftedPath, UNREADABLE};

    fn master(seed: u8) -> Xpriv {
        Xpriv::new_master(Network::Regtest, &[seed; 32]).expect("master")
    }

    fn fingerprint(seed: u8) -> String {
        master(seed).fingerprint(&Secp256k1::new()).to_string()
    }

    /// The multipath key of `seed`, its receive branch at `receive`.
    fn key(seed: u8, receive: u32) -> String {
        format!(
            "[{}]{}/<{receive};{}>/*",
            fingerprint(seed),
            Xpub::from_priv(&Secp256k1::new(), &master(seed)),
            receive + 1
        )
    }

    fn descriptor(text: &str) -> WalletDescriptor {
        parse_musig_descriptor(text).expect("descriptor")
    }

    /// Threshold, signers, older() and after() of each path.
    fn summary(paths: &[LiftedPath]) -> Vec<(u32, Vec<String>, u32, u32)> {
        paths
            .iter()
            .map(|path| {
                (
                    path.threshold,
                    path.fingerprints()
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    path.relative,
                    path.absolute,
                )
            })
            .collect()
    }

    fn signers(seeds: &[u8]) -> Vec<String> {
        seeds.iter().map(|seed| fingerprint(*seed)).collect()
    }

    #[test]
    fn a_wsh_lifts_to_its_primary_and_recovery_paths() {
        // Compiled as Liana does: 2-of-2 now, 2-of-3 after 52596 blocks.
        let text = format!(
            "wsh(or_i(and_v(v:thresh(2,pkh({}),a:pkh({}),a:pkh({})),older(52596)),and_v(v:pk({}),pk({}))))",
            key(1, 2),
            key(2, 2),
            key(3, 0),
            key(1, 0),
            key(2, 0)
        );
        let paths = lift_paths(&descriptor(&text)).expect("a list of paths");
        assert_eq!(
            summary(&paths),
            [
                (2, signers(&[1, 2]), 0, 0),
                (2, signers(&[1, 2, 3]), 52596, 0)
            ],
            "the path without timelock comes first"
        );
    }

    #[test]
    fn every_key_of_a_recovery_is_told_from_its_timelock() {
        let text = format!(
            "wsh(or_d(pk({}),and_v(v:pkh({}),and_v(v:pkh({}),older(10)))))",
            key(1, 0),
            key(2, 0),
            key(3, 0)
        );
        assert_eq!(
            summary(&lift_paths(&descriptor(&text)).expect("a list of paths")),
            [(1, signers(&[1]), 0, 0), (2, signers(&[2, 3]), 10, 0)],
            "the threshold counts the keys, not the timelock"
        );
    }

    #[test]
    fn a_one_of_n_primary_and_two_recoveries_are_three_paths() {
        let text = format!(
            "wsh(or_i(and_v(v:pkh({}),older(30)),or_i(and_v(v:pkh({}),older(20)),multi(1,{},{}))))",
            key(4, 0),
            key(3, 0),
            key(1, 0),
            key(2, 0)
        );
        assert_eq!(
            summary(&lift_paths(&descriptor(&text)).expect("a list of paths")),
            [
                (1, signers(&[1, 2]), 0, 0),
                (1, signers(&[3]), 20, 0),
                (1, signers(&[4]), 30, 0)
            ],
            "the primary keys stay together, the recoveries follow by timelock"
        );
    }

    #[test]
    fn a_wsh_that_is_not_a_list_of_paths_is_refused() {
        let decaying = format!(
            "wsh(thresh(2,pk({}),s:pk({}),sln:older(10)))",
            key(1, 0),
            key(2, 0)
        );
        let hash = format!(
            "wsh(and_v(v:pk({}),sha256({})))",
            key(1, 0),
            "11".repeat(32)
        );
        let time = format!("wsh(and_v(v:pk({}),older(4194305)))", key(1, 0));
        for text in [decaying, hash, time] {
            assert_eq!(
                lift_paths(&descriptor(&text)),
                Err(UNREADABLE.to_string()),
                "{text} is not a threshold of keys with a timelock in blocks"
            );
        }
    }

    #[test]
    fn a_tr_lifts_to_its_internal_key_and_leaves() {
        let text = format!(
            "tr({},{{multi_a(2,{},{},{}),and_v(v:pk({}),after(900000))}})",
            key(1, 0),
            key(1, 2),
            key(2, 0),
            key(3, 0),
            key(4, 0)
        );
        assert_eq!(
            summary(&lift_paths(&descriptor(&text)).expect("a list of paths")),
            [
                (1, signers(&[1]), 0, 0),
                (2, signers(&[1, 2, 3]), 0, 0),
                (1, signers(&[4]), 0, 900_000)
            ],
            "the internal key, then the leaves in depth-first order"
        );
    }

    #[test]
    fn a_transaction_names_its_path_by_its_exact_timelock() {
        let spending = |sequence, lock_time| Transaction {
            version: Version::TWO,
            lock_time,
            input: vec![TxIn {
                sequence,
                ..TxIn::default()
            }],
            output: Vec::new(),
        };
        let height = |height| LockTime::from_height(height).expect("height");
        let rbf = Sequence::ENABLE_RBF_NO_LOCKTIME;
        for (tx, path) in [
            (spending(rbf, LockTime::ZERO), (0, 0)),
            (spending(rbf, height(890_000)), (0, 0)),
            (
                spending(Sequence::from_height(10), height(890_000)),
                (10, 0),
            ),
            (spending(Sequence::from_height(11), LockTime::ZERO), (0, 0)),
            (spending(rbf, height(900_000)), (0, 900_000)),
            (spending(Sequence::MAX, height(900_000)), (0, 0)),
        ] {
            assert_eq!(
                paths_of_tx(&tx, vec![(0, 0), (10, 0), (20, 0), (0, 900_000)], |path| {
                    *path
                }),
                [path],
                "sequence {} and locktime {}",
                tx.input[0].sequence,
                tx.lock_time
            );
        }
    }
}
