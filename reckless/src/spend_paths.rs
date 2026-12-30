//! Which spend path of a descriptor a transaction was made for, told by its timelocks.

use bitcoin::{bip32::KeySource, Transaction};
use bwk::{
    bwk_descriptor::{
        spend::{
            policy::{self, PolicyPath},
            Locks,
        },
        wallet::WalletDescriptor,
    },
    bwk_tx::bwk_psbt::taproot::is_partial_tap_tree,
};

/// The older() blocks and the after() height of `locks`, 0 for none.
pub(crate) fn timelocks(locks: Locks) -> (u32, u32) {
    (
        locks.relative.map_or(0, |lock| lock.to_consensus_u32()),
        locks.absolute.map_or(0, |lock| lock.to_consensus_u32()),
    )
}

fn has_key(path: &PolicyPath, (fingerprint, derivation): &KeySource) -> bool {
    let steps: &[_] = derivation.as_ref();
    // Without the address index.
    let Some((_, branch)) = steps.split_last() else {
        return false;
    };
    path.keys.iter().any(|key| {
        key.master_fingerprint() == *fingerprint
            && key
                .full_derivation_paths()
                .iter()
                .any(|path| AsRef::<[_]>::as_ref(path) == branch)
    })
}

/// Whether `tx` carries exactly these timelocks.
fn carries(tx: &Transaction, relative: u32, absolute: u32) -> bool {
    let sequences = tx.input.iter().all(|input| {
        if relative == 0 {
            return !input.sequence.is_final();
        }
        input
            .sequence
            .to_relative_lock_time()
            .is_some_and(|lock| lock.to_consensus_u32() == relative)
    });
    sequences && (absolute == 0 || tx.lock_time.to_consensus_u32() == absolute)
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
    let paths = policy::paths(descriptor).map_err(|e| e.to_string())?;
    let paths = paths_of_tx(&psbt.unsigned_tx, paths, |path| timelocks(path.locks));
    let signs = |source: &KeySource| paths.iter().any(|path| has_key(path, source));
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
    use bitcoin::{absolute::LockTime, transaction::Version, Sequence, Transaction, TxIn};

    use crate::spend_paths::paths_of_tx;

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
