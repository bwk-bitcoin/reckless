//! Coins of other accounts a transaction spends next to the account's own.

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use bitcoin::{psbt::Input, OutPoint, Psbt, Sequence, Transaction};
use bwk::{
    bwk_coin::{Coin, CoinSpendInfo, CoinStatus, KeyChain},
    bwk_descriptor::{spend::Locks, wallet::WalletDescriptor},
    bwk_tx::{
        bwk_psbt::{sp::sp_input_tweak, PsbtV2},
        transaction::estimated_weight_raw,
    },
    miniscript,
};

use crate::{
    account::{parse_outpoint, MSATS_PER_SAT},
    coordination::{construction_envelope, variant_locks},
    ffi::{Output, RustExternalInput, SavedPsbtRecord, TransactionTemplate},
    psbt_identity::{parse_hex, view},
};

const MUSIG_BLOCKS_SP: &str =
    "A MuSig2 coin of another account cannot be spent with a silent payment output, the change \
     of this account included: spend it from its own account";

struct ExternalCoin {
    coin: Coin,
    envelope: PsbtV2,
    locks: Locks,
    /// Its output key is a MuSig2 aggregate: no signer can give its silent payment share.
    musig_output_key: bool,
}

/// The external inputs of a template, each checked against its own wallet.
pub(crate) struct ExternalCoins(Vec<ExternalCoin>);

impl ExternalCoins {
    /// `owned` tells the coins of the sending account, which are none of another one.
    pub(crate) fn read(
        template: &TransactionTemplate,
        owned: impl Fn(&OutPoint) -> bool,
    ) -> Result<Self, String> {
        let mut seen = BTreeSet::new();
        let coins = template
            .external_inputs
            .iter()
            .map(|input| {
                let external = external_coin(input)
                    .map_err(|e| format!("Coin {} of {}: {e}", input.outpoint, input.account))?;
                let outpoint = external.coin.outpoint;
                if owned(&outpoint) {
                    return Err(format!("Coin {outpoint} is one of this account"));
                }
                if !seen.insert(outpoint) {
                    return Err(format!("Coin {outpoint} is spent twice"));
                }
                Ok(external)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self(coins))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn coins(&self) -> impl Iterator<Item = Coin> + '_ {
        self.0.iter().map(|external| external.coin.clone())
    }

    pub(crate) fn spends(&self, outpoint: &OutPoint) -> bool {
        self.0
            .iter()
            .any(|external| external.coin.outpoint == *outpoint)
    }

    /// What the account's own coins have to pay for outputs of `output_total` sats weighing
    /// `output_weights`, past what these coins bring.
    pub(crate) fn own_target(
        &self,
        template: &TransactionTemplate,
        output_total: u64,
        output_weights: &[u64],
        feerate_msats_vb: u64,
    ) -> u64 {
        if self.is_empty() {
            return output_total;
        }
        let weights: Vec<_> = self.coins().map(|coin| coin.satisfaction_size).collect();
        let fee = if template.fee > 0 {
            template.fee
        } else {
            estimated_weight_raw(&weights, output_weights)
                .to_vbytes_ceil()
                .saturating_mul(feerate_msats_vb)
                / MSATS_PER_SAT
        };
        let brought = self.coins().fold(0_u64, |total, coin| {
            total.saturating_add(coin.value().to_sat())
        });
        output_total.saturating_add(fee).saturating_sub(brought)
    }

    /// Refused when a coin blocks the silent payment outputs of the transaction.
    pub(crate) fn allow_sp_outputs(&self) -> Result<(), String> {
        if self.0.iter().any(|external| external.musig_output_key) {
            return Err(MUSIG_BLOCKS_SP.into());
        }
        Ok(())
    }

    /// Replaces the inputs of `psbt` spending these coins by the ones their accounts export,
    /// and applies their timelocks.
    pub(crate) fn place(&self, psbt: &mut PsbtV2) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        for external in &self.0 {
            let input = psbt
                .inputs
                .iter_mut()
                .find(|input| input.previous_output == external.coin.outpoint)
                .ok_or_else(|| missing(&external.coin.outpoint))?;
            input.psbt = external.envelope.inputs[0].psbt.clone();
            merge(&mut psbt.xpub, &external.envelope.xpub)?;
            merge(&mut psbt.proprietary, &external.envelope.proprietary)?;
            merge(&mut psbt.unknown, &external.envelope.unknown)?;
        }
        let mut tx = psbt
            .to_bitcoin_psbt_with_empty_sp_outputs()
            .map_err(|e| e.to_string())?
            .unsigned_tx;
        self.apply_locks(&mut tx)?;
        psbt.fallback_lock_time = Some(tx.lock_time);
        for (input, locked) in psbt.inputs.iter_mut().zip(tx.input) {
            input.sequence = locked.sequence;
        }
        Ok(())
    }

    /// Raises the timelocks of `tx` to those of these coins, refused when they cannot be met
    /// together.
    pub(crate) fn apply_locks(&self, tx: &mut Transaction) -> Result<(), String> {
        for external in &self.0 {
            let outpoint = external.coin.outpoint;
            let index = tx
                .input
                .iter()
                .position(|input| input.previous_output == outpoint)
                .ok_or_else(|| missing(&outpoint))?;
            external.locks.apply(tx, index).map_err(|e| {
                format!("The timelocks of {outpoint} conflict with those of another coin: {e}")
            })?;
        }
        Ok(())
    }

    /// Refuses a PSBT whose inputs spending these coins are not as `place` leaves them.
    pub(crate) fn placed_in(&self, psbt: &Psbt) -> Result<(), String> {
        for external in &self.0 {
            let outpoint = external.coin.outpoint;
            let (_, input) = psbt
                .unsigned_tx
                .input
                .iter()
                .zip(&psbt.inputs)
                .find(|(txin, _)| txin.previous_output == outpoint)
                .ok_or_else(|| missing(&outpoint))?;
            if *input != external.envelope.inputs[0].psbt {
                return Err(format!(
                    "The input spending {outpoint} is not the one its account exports: craft \
                     this transaction again"
                ));
            }
        }
        Ok(())
    }
}

/// Gives `template`, what `psbt` states, all `former`, the saved PSBT it replaces, tells past its
/// own content: the description of each recipient still paid, and each coin of another account
/// still spent on the same path.
pub(crate) fn keep_told(
    template: &mut TransactionTemplate,
    psbt: &Psbt,
    former: &SavedPsbtRecord,
) -> Result<(), String> {
    keep_labels(&mut template.outputs, &former.tx_template.outputs);
    let former_tx = view(&parse_hex(&former.current_psbt_v2_hex)?)?.unsigned_tx;
    for external in &former.tx_template.external_inputs {
        if same_path(external, psbt, &former_tx)? {
            template.external_inputs.push(external.clone());
        }
    }
    Ok(())
}

/// Several recipients may have the same address: the amount tells them apart first.
fn keep_labels(outputs: &mut [Output], former: &[Output]) {
    let mut former: Vec<_> = former.iter().collect();
    let mut outputs: Vec<_> = outputs.iter_mut().collect();
    for same_amount in [true, false] {
        outputs.retain_mut(|output| {
            let same = former.iter().position(|known| {
                known.address.eq_ignore_ascii_case(&output.address)
                    && (!same_amount || known.amount == output.amount)
            });
            let Some(index) = same else {
                return true;
            };
            output.label = former.remove(index).label.clone();
            false
        });
    }
}

/// Whether `psbt` spends the coin `external` on the path its account exported, as `former` did.
fn same_path(
    external: &RustExternalInput,
    psbt: &Psbt,
    former: &Transaction,
) -> Result<bool, String> {
    let outpoint = parse_outpoint(&external.outpoint).map_err(|e| e.to_string())?;
    let tx = &psbt.unsigned_tx;
    let spending = |tx: &Transaction| {
        tx.input
            .iter()
            .position(|input| input.previous_output == outpoint)
    };
    let (Some(index), Some(former_index)) = (spending(tx), spending(former)) else {
        return Ok(false);
    };
    let sequence = tx.input[index].sequence;
    let former_sequence = former.input[former_index].sequence;
    if sequence.to_relative_lock_time() != former_sequence.to_relative_lock_time() {
        return Ok(false);
    }
    // The transaction's own timelock chooses a path of such a wallet only.
    let waits = external.variant.descriptor.contains("after(");
    if waits
        && (tx.lock_time != former.lock_time
            || sequence.enables_absolute_lock_time()
                != former_sequence.enables_absolute_lock_time())
    {
        return Ok(false);
    }
    let envelope = construction_envelope(&external.variant).map_err(|(_, error)| error)?;
    Ok(same_scripts(&psbt.inputs[index], &envelope.inputs[0].psbt))
}

/// Whether `input` tells no other script than `exported`. Without its leaf it is spent by key.
fn same_scripts(input: &Input, exported: &Input) -> bool {
    fn same<T: PartialEq>(given: &Option<T>, exported: &Option<T>) -> bool {
        given.is_none() || given == exported
    }
    input.tap_scripts == exported.tap_scripts
        && same(&input.witness_script, &exported.witness_script)
        && same(&input.redeem_script, &exported.redeem_script)
        && same(&input.tap_internal_key, &exported.tap_internal_key)
        && same(&input.tap_merkle_root, &exported.tap_merkle_root)
}

fn missing(outpoint: &OutPoint) -> String {
    format!("The transaction does not spend {outpoint}: craft it again")
}

fn external_coin(input: &RustExternalInput) -> Result<ExternalCoin, String> {
    let variant = &input.variant;
    let envelope = construction_envelope(variant).map_err(|(_, error)| error)?;
    let exported = &envelope.inputs[0];
    let outpoint = parse_outpoint(&input.outpoint).map_err(|e| e.to_string())?;
    if exported.previous_output != outpoint {
        return Err("its account exports another coin".into());
    }
    let txout = exported
        .psbt
        .witness_utxo
        .clone()
        .or_else(|| {
            exported
                .psbt
                .non_witness_utxo
                .as_ref()
                .and_then(|tx| tx.output.get(outpoint.vout as usize))
                .cloned()
        })
        .ok_or("its account exports no previous output")?;
    if txout.value.to_sat() != input.amount {
        return Err("its amount is not the one its account exports".into());
    }
    let (spend_info, musig_output_key) = if variant.descriptor.is_empty() {
        let tweak = sp_input_tweak(&exported.psbt)
            .map_err(|e| e.to_string())?
            .ok_or("its silent payment tweak is missing")?;
        (CoinSpendInfo::Sp { tweak }, false)
    } else {
        let descriptor =
            WalletDescriptor::from_str(&variant.descriptor).map_err(|e| e.to_string())?;
        let musig = matches!(&descriptor, miniscript::Descriptor::Tr(tr)
            if tr.internal_key().is_musig());
        let coin_path = (KeyChain::from(variant.keychain), variant.derivation_index);
        (
            CoinSpendInfo::Bip32 {
                coin_path,
                descriptor,
            },
            musig,
        )
    };
    Ok(ExternalCoin {
        coin: Coin {
            txout,
            outpoint,
            height: None,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: variant.satisfaction_wu,
            spend_info,
        },
        locks: variant_locks(variant).map_err(|(_, error)| error)?,
        envelope,
        musig_output_key,
    })
}

fn merge<K: Ord + Clone, V: PartialEq + Clone>(
    into: &mut BTreeMap<K, V>,
    from: &BTreeMap<K, V>,
) -> Result<(), String> {
    for (key, value) in from {
        if into
            .insert(key.clone(), value.clone())
            .is_some_and(|previous| previous != *value)
        {
            return Err("Two coins need different global PSBT fields".into());
        }
    }
    Ok(())
}
