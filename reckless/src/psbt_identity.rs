//! Which transaction a PSBT is of, one whose silent payment outputs have no script yet
//! included.

use bitcoin::{Psbt, ScriptBuf, Sequence, Txid};
use bwk_sp::bwk_tx::bwk_psbt::{sp::sp_v0_output, PsbtV2};

use crate::keys::psbt::parse_v2;

/// What stands for the script of a silent payment output in the unique id (BIP-375) starts
/// with it, before the scan key and the spend key.
const SP_V0_VERSION: u8 = 0;

#[derive(Debug, Clone)]
pub(crate) struct PsbtIdentity {
    /// The unique id of BIP-370 and BIP-375, the same before and after the silent payment
    /// outputs get their script.
    unique_id: Txid,
    /// The unique id leaves them out, and with them the timelocked path taken.
    sequences: Vec<Sequence>,
    /// None while an output has no script.
    txid: Option<Txid>,
}

impl PsbtIdentity {
    pub(crate) fn of(psbt: &PsbtV2) -> Result<Self, String> {
        let mut tx = view(psbt)?.unsigned_tx;
        let sequences = tx.input.iter().map(|input| input.sequence).collect();
        let pending = psbt
            .outputs
            .iter()
            .any(|output| output.script_pubkey.is_none());
        let txid = (!pending).then(|| tx.compute_txid());
        for input in &mut tx.input {
            input.sequence = Sequence::ZERO;
        }
        for (index, (paid, output)) in tx.output.iter_mut().zip(&psbt.outputs).enumerate() {
            let sp = sp_v0_output(&output.psbt)
                .map_err(|e| format!("Output #{index} has invalid silent payment fields: {e:?}"))?;
            match sp {
                Some(sp) => {
                    let mut script = vec![SP_V0_VERSION];
                    script.extend(sp.scan_key.serialize());
                    script.extend(sp.spend_key.serialize());
                    paid.script_pubkey = ScriptBuf::from_bytes(script);
                }
                None if output.script_pubkey.is_none() => {
                    return Err(format!(
                        "Output #{index} tells neither script nor recipient"
                    ));
                }
                None => (),
            }
        }
        Ok(Self {
            unique_id: tx.compute_txid(),
            sequences,
            txid,
        })
    }

    pub(crate) fn read(psbt_v2_hex: &str) -> Result<Self, String> {
        Self::of(&parse_hex(psbt_v2_hex)?)
    }

    pub(crate) fn same_transaction(&self, other: &Self) -> bool {
        self.unique_id == other.unique_id
            && self.sequences == other.sequences
            && match (self.txid, other.txid) {
                (Some(own), Some(other)) => own == other,
                _ => true,
            }
    }

    /// The txid, the unique id while it is not known.
    pub(crate) fn id(&self) -> Txid {
        self.txid.unwrap_or(self.unique_id)
    }

    /// Whether the hex `id` is its txid or its unique id.
    pub(crate) fn is_named(&self, id: &str) -> bool {
        id.parse::<Txid>()
            .is_ok_and(|id| id == self.unique_id || Some(id) == self.txid)
    }
}

pub(crate) fn parse_hex(psbt_v2_hex: &str) -> Result<PsbtV2, String> {
    let bytes = hex::decode(psbt_v2_hex.trim()).map_err(|e| format!("Invalid PSBT hex: {e}"))?;
    parse_v2(&bytes).map_err(|e| format!("Invalid PSBT: {e}"))
}

/// `psbt` as a v0 PSBT to read its fields: an output with no script yet has an empty one, so
/// its txid is none.
pub(crate) fn view(psbt: &PsbtV2) -> Result<Psbt, String> {
    psbt.to_bitcoin_psbt_with_empty_sp_outputs()
        .map_err(|e| format!("Invalid PSBT: {e:?}"))
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime,
        hashes::Hash,
        secp256k1::{PublicKey, Secp256k1, SecretKey},
        transaction::Version,
        Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WScriptHash,
    };
    use bwk_sp::bwk_tx::bwk_psbt::{sp::set_sp_v0_output, PsbtV2};

    use crate::psbt_identity::PsbtIdentity;

    fn key(byte: u8) -> PublicKey {
        let secret = SecretKey::from_slice(&[byte; 32]).expect("secret key");
        PublicKey::from_secret_key(&Secp256k1::new(), &secret)
    }

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([byte; 32]))
    }

    fn plain() -> PsbtV2 {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: script(1),
            }],
        };
        PsbtV2::from_bitcoin_psbt(Psbt::from_unsigned_tx(tx).expect("unsigned transaction"))
            .expect("PSBT v2")
    }

    /// `plain` paying a silent payment address of spend key `spend`, its script not known.
    fn pending(spend: u8) -> PsbtV2 {
        let mut psbt = plain();
        psbt.outputs[0].script_pubkey = None;
        set_sp_v0_output(&mut psbt.outputs[0].psbt, key(1), key(spend), None);
        psbt
    }

    fn identity(psbt: &PsbtV2) -> PsbtIdentity {
        PsbtIdentity::of(psbt).expect("identity")
    }

    #[test]
    fn a_silent_payment_transaction_keeps_its_identity_when_its_script_is_known() {
        let draft = pending(2);
        let mut derived = draft.clone();
        derived.outputs[0].script_pubkey = Some(script(3));
        let (before, after) = (identity(&draft), identity(&derived));
        assert!(before.same_transaction(&after), "the same transaction");
        assert!(after.same_transaction(&before), "whichever is asked");
        let real = derived
            .to_bitcoin_psbt_with_empty_sp_outputs()
            .expect("v0 view")
            .unsigned_tx
            .compute_txid();
        assert_eq!(after.id(), real, "its txid once known");
        assert_ne!(before.id(), real, "its unique id before");
        assert!(
            after.is_named(&before.id().to_string()),
            "the unique id still names it"
        );
        assert!(after.is_named(&real.to_string()), "and so does its txid");
        assert!(!before.is_named("not a txid"), "nothing else does");
    }

    #[test]
    fn transactions_paying_others_or_waiting_otherwise_are_told_apart() {
        let draft = identity(&pending(2));
        assert!(
            !draft.same_transaction(&identity(&pending(4))),
            "another recipient"
        );
        let mut waiting = pending(2);
        waiting.inputs[0].sequence = Sequence::from_height(10);
        assert!(
            !draft.same_transaction(&identity(&waiting)),
            "a timelocked path"
        );
        let mut derived = [pending(2), pending(2)];
        derived[0].outputs[0].script_pubkey = Some(script(3));
        derived[1].outputs[0].script_pubkey = Some(script(4));
        assert!(
            !identity(&derived[0]).same_transaction(&identity(&derived[1])),
            "two scripts derived for one recipient make two transactions"
        );
    }

    #[test]
    fn a_plain_transaction_is_named_by_its_txid_alone_with_its_sequences() {
        let psbt = plain();
        let txid = psbt
            .to_bitcoin_psbt_with_empty_sp_outputs()
            .expect("v0 view")
            .unsigned_tx
            .compute_txid();
        assert_eq!(identity(&psbt).id(), txid);
        let mut nothing = plain();
        nothing.outputs[0].script_pubkey = None;
        let error = PsbtIdentity::of(&nothing).expect_err("neither script nor recipient");
        assert!(!error.is_empty(), "says why");
    }
}
