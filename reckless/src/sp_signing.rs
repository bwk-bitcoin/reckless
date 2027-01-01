//! Who is left to sign a transaction of a silent payment account.

use std::{collections::BTreeSet, str::FromStr};

use bitcoin::{
    hex::DisplayHex, psbt::Input as PsbtInput, secp256k1::Secp256k1, Address, Network, Psbt,
    Script, ScriptBuf, Transaction, TxOut,
};
use bwk::miniscript::psbt::PsbtExt;
use bwk_sp::{
    bwk_sign::bwk_descriptor::sp_descriptor::SpDescriptor,
    bwk_tx::bwk_psbt::{sp::sp_v0_output, Input, Output, PsbtV2},
    receiver::RecipientAddress,
};

use crate::{
    ffi::{
        LabelEntry, LabelKind, MusigExternalWallet, MusigRound, SpSignRequest, SpSigningState,
        TransactionTemplate,
    },
    keys::{
        bridge::merge_signed_psbt,
        psbt::{missing_shares, parse_v2, sp_outputs_pending},
    },
    psbt_transfer::decode_psbt_text,
    signing_wallets::{
        aggregate, external_wallets, merge_answer, merge_preimages, update, waits_for_preimage,
    },
};

/// See the bridge declaration of `Account::signing_state`.
pub(crate) fn state(
    template: &TransactionTemplate,
    bytes: &[u8],
    descriptor: &str,
) -> Result<SpSigningState, String> {
    let psbt = parse(bytes)?;
    let mut wallets = wallets_of(template, &psbt)?;
    let mut state = SpSigningState {
        is_ok: true,
        several: !wallets.is_empty(),
        registrations: wallets
            .iter()
            .flat_map(|wallet| wallet.registrations.iter().cloned())
            .collect(),
        ..SpSigningState::default()
    };
    let own = |fingerprint: String, psbt_v2_hex: String| SpSignRequest {
        fingerprint,
        account: String::new(),
        descriptor: descriptor.to_string(),
        psbt_v2_hex,
    };
    let psbt_v2_hex = hex::encode(bytes);
    if sp_outputs_pending(&psbt).map_err(|e| e.to_string())? {
        if wallets.is_empty() {
            state.requests.push(own(String::new(), psbt_v2_hex));
            return Ok(state);
        }
        let own_key = SpDescriptor::from_str(descriptor)
            .ok()
            .and_then(|descriptor| descriptor.fingerprint());
        // The account's own keys last: the one that completes the shares signs at once.
        let mut own_requests = Vec::new();
        let mut asked = BTreeSet::new();
        for (outpoint, owners) in missing_shares(&psbt, own_key).map_err(|e| e.to_string())? {
            state.elsewhere |= owners.is_empty();
            let wallet = wallets
                .iter()
                .find(|wallet| wallet.outpoints.contains(&outpoint.to_string()));
            for fingerprint in owners {
                if !asked.insert(fingerprint) {
                    continue;
                }
                let fingerprint = fingerprint.to_string();
                match wallet {
                    Some(wallet) => state.requests.push(SpSignRequest {
                        fingerprint,
                        account: wallet.account.clone(),
                        descriptor: wallet.descriptor.clone(),
                        psbt_v2_hex: psbt_v2_hex.clone(),
                    }),
                    None => own_requests.push(own(fingerprint, psbt_v2_hex.clone())),
                }
            }
        }
        state.requests.append(&mut own_requests);
        return Ok(state);
    }

    let own_request = update(&psbt_v2_hex, &mut wallets)?;
    state.preimages = waits_for_preimage(&wallets);
    let v0 = psbt.into_bitcoin_psbt().map_err(|e| e.to_string())?;
    if !own_signed(&v0, &wallets) {
        state.requests.push(own(String::new(), own_request));
    }
    for wallet in &wallets {
        if wallet.signers.is_empty() {
            state.elsewhere |= !signed(&v0, |outpoint| wallet.outpoints.contains(outpoint));
            continue;
        }
        for fingerprint in wallet.signers.iter().filter(|signer| owes(wallet, signer)) {
            state.requests.push(SpSignRequest {
                fingerprint: fingerprint.clone(),
                account: wallet.account.clone(),
                descriptor: wallet.descriptor.clone(),
                psbt_v2_hex: wallet.psbt_v2_hex.clone(),
            });
        }
    }
    Ok(state)
}

/// Whether `signer` has something to give in the current round of `wallet`.
fn owes(wallet: &MusigExternalWallet, signer: &str) -> bool {
    let cosigner = wallet
        .round
        .cosigners
        .iter()
        .find(|cosigner| cosigner.fingerprint.eq_ignore_ascii_case(signer));
    match (cosigner, wallet.round.round) {
        (Some(cosigner), MusigRound::Nonces) => cosigner.nonces < cosigner.expected,
        _ => !wallet.signers_done.iter().any(|done| done == signer),
    }
}

/// Whether the inputs of `psbt` spending the outpoints `chosen` picks have every signature.
fn signed(psbt: &Psbt, chosen: impl Fn(&String) -> bool) -> bool {
    let secp = Secp256k1::verification_only();
    let mut trial = psbt.clone();
    (0..psbt.inputs.len()).all(|index| {
        let input = &psbt.inputs[index];
        !chosen(&psbt.unsigned_tx.input[index].previous_output.to_string())
            || input.final_script_witness.is_some()
            || input.final_script_sig.is_some()
            || trial.finalize_inp_mut(&secp, index).is_ok()
    })
}

/// See the bridge declaration of `Account::merge_signed`.
pub(crate) fn merge(
    template: &TransactionTemplate,
    bytes: &[u8],
    answer: &[u8],
) -> Result<Vec<u8>, String> {
    let psbt = parse(bytes)?;
    let answer = decode_psbt_text(answer)?;
    let pending = sp_outputs_pending(&psbt).map_err(|e| e.to_string())?;
    // An older copy: every share is in already, and nothing is signed before.
    if !pending && sp_outputs_pending(&answer).map_err(|e| e.to_string())? {
        return Ok(bytes.to_vec());
    }
    let answer = answer
        .serialize()
        .map(hex::encode)
        .map_err(|e| e.to_string())?;
    let current = hex::encode(bytes);
    let merged = if pending {
        let merged = merge_signed_psbt(&current, &answer);
        if !merged.is_ok {
            return Err(merged.error);
        }
        merge_preimages(&merged.psbt_v2_hex, &answer)?
    } else {
        merge_answer(&current, &wallets_of(template, &psbt)?, &answer)?
    };
    hex::decode(merged).map_err(|e| e.to_string())
}

/// The signatures a transaction needs and has, one for the account's coins and one per key of
/// each other wallet.
#[derive(Default)]
pub(crate) struct Progress {
    pub(crate) required: u32,
    pub(crate) complete: u32,
    /// Whether every signer is known.
    pub(crate) known: bool,
    /// Whether the account's own coins are signed.
    pub(crate) own: bool,
}

/// Where the signatures of `bytes`, a PSBTv2 of `template`, are: a `finalized` one has them
/// all, and one whose silent payment outputs wait for their script none.
pub(crate) fn progress(
    template: &TransactionTemplate,
    bytes: &[u8],
    finalized: bool,
) -> Result<Progress, String> {
    let psbt = parse(bytes)?;
    let mut wallets = wallets_of(template, &psbt)?;
    let external: usize = wallets.iter().map(|wallet| wallet.signers.len()).sum();
    let required = 1 + external as u32;
    let known = wallets.iter().all(|wallet| !wallet.signers.is_empty());
    let (own, complete) = if finalized {
        (true, required)
    } else if sp_outputs_pending(&psbt).map_err(|e| e.to_string())? {
        (false, 0)
    } else {
        update(&hex::encode(bytes), &mut wallets)?;
        let v0 = psbt.into_bitcoin_psbt().map_err(|e| e.to_string())?;
        let done: usize = wallets.iter().map(|wallet| wallet.signers_done.len()).sum();
        let own = own_signed(&v0, &wallets);
        (own, u32::from(own) + done as u32)
    };
    Ok(Progress {
        required,
        complete,
        known,
        own,
    })
}

/// Whether the account's own inputs, those of none of `wallets`, are signed.
fn own_signed(psbt: &Psbt, wallets: &[MusigExternalWallet]) -> bool {
    signed(psbt, |outpoint| {
        !wallets
            .iter()
            .any(|wallet| wallet.outpoints.contains(outpoint))
    })
}

/// `signed`, the PSBTv2 `tx` was finalized from, as a finalized PSBT: its inputs keep what they
/// spend, the witness of `tx` and what no one signs with.
pub(crate) fn finalized(signed: &[u8], tx: &Transaction) -> Result<Vec<u8>, String> {
    let mut psbt = parse(signed)?;
    for (input, txin) in psbt.inputs.iter_mut().zip(&tx.input) {
        let fields = std::mem::take(&mut input.psbt);
        input.psbt = PsbtInput {
            non_witness_utxo: fields.non_witness_utxo,
            witness_utxo: fields.witness_utxo,
            final_script_sig: (!txin.script_sig.is_empty()).then(|| txin.script_sig.clone()),
            final_script_witness: (!txin.witness.is_empty()).then(|| txin.witness.clone()),
            proprietary: fields.proprietary,
            unknown: fields.unknown,
            ..PsbtInput::default()
        };
    }
    psbt.serialize().map_err(|e| e.to_string())
}

/// `bytes`, a signed PSBTv2 of `template`, with the MuSig2 signatures of the other wallets
/// aggregated: an account only finalizes plain ones.
pub(crate) fn aggregated(template: &TransactionTemplate, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut psbt = parse(bytes)?;
    let wallets = wallets_of(template, &psbt)?;
    if wallets.is_empty() {
        return Ok(bytes.to_vec());
    }
    let mut v0 = psbt
        .clone()
        .into_bitcoin_psbt()
        .map_err(|e| e.to_string())?;
    aggregate(&mut v0, &wallets)?;
    for (input, aggregated) in psbt.inputs.iter_mut().zip(v0.inputs) {
        input.psbt = aggregated;
    }
    psbt.serialize().map_err(|e| e.to_string())
}

/// The descriptions `template` gives its recipients, as labels of what `tx` pays, the
/// finalized transaction of the PSBTv2 `bytes`: the address, or the output when that address
/// is not the one typed (a silent payment, data).
pub(crate) fn recipient_labels(
    template: &TransactionTemplate,
    bytes: &[u8],
    tx: &Transaction,
    network: Network,
) -> Result<Vec<LabelEntry>, String> {
    let psbt = parse(bytes)?;
    let txid = tx.compute_txid();
    let mut paid = BTreeSet::new();
    let mut labels = Vec::new();
    // The MAX recipient has the output left of those to its address.
    let (max, fixed): (Vec<_>, Vec<_>) = template.outputs.iter().partition(|output| output.max);
    for output in fixed.into_iter().chain(max) {
        let recipient =
            RecipientAddress::parse(&output.address, network).map_err(|e| e.to_string())?;
        if let RecipientAddress::LegacyAddress(address) = &recipient {
            if !output.label.is_empty() {
                labels.push(LabelEntry {
                    kind: LabelKind::Address,
                    id: address.to_string(),
                    text: output.label.clone(),
                });
            }
            continue;
        }
        let vout = psbt.outputs.iter().enumerate().position(|(vout, paying)| {
            !paid.contains(&vout)
                && (output.max || paying.amount.to_sat() == output.amount)
                && pays(paying, &recipient)
        });
        let vout = vout.ok_or_else(|| format!("No output pays {}", output.address))?;
        paid.insert(vout);
        if !output.label.is_empty() {
            labels.push(LabelEntry {
                kind: LabelKind::Outpoint,
                id: format!("{txid}:{vout}"),
                text: output.label.clone(),
            });
        }
    }
    Ok(labels)
}

/// Whether `output` pays `recipient`.
pub(crate) fn pays(output: &Output, recipient: &RecipientAddress) -> bool {
    match recipient {
        RecipientAddress::SpAddress(address) => {
            sp_v0_output(&output.psbt).ok().flatten().is_some_and(|sp| {
                sp.scan_key == address.get_scan_key() && sp.spend_key == address.get_spend_key()
            })
        }
        RecipientAddress::Data(data) => output
            .script_pubkey
            .as_ref()
            .is_some_and(|script| script.is_op_return() && script.as_bytes().ends_with(data)),
        RecipientAddress::LegacyAddress(address) => {
            output.script_pubkey.as_ref() == Some(&address.script_pubkey())
        }
    }
}

/// What a template names the output of `script`: its address, or the data of an OP_RETURN in
/// hex. None for a script that neither tells.
pub(crate) fn recipient_of(script: &Script, network: Network) -> Option<String> {
    if let Ok(address) = Address::from_script(script, network) {
        return Some(address.to_string());
    }
    let push = script.instructions().nth(1)?.ok()?;
    let data = push.push_bytes().filter(|data| !data.is_empty())?;
    (ScriptBuf::new_op_return(data) == *script).then(|| data.as_bytes().to_lower_hex_string())
}

/// The output `input` spends, when the PSBT tells it.
pub(crate) fn previous_output(input: &Input) -> Option<TxOut> {
    input.psbt.witness_utxo.clone().or_else(|| {
        let tx = input.psbt.non_witness_utxo.as_ref()?;
        tx.output.get(input.previous_output.vout as usize).cloned()
    })
}

fn parse(bytes: &[u8]) -> Result<PsbtV2, String> {
    parse_v2(bytes).map_err(|e| e.to_string())
}

/// The wallets other than the account's own that `psbt`, of `template`, spends coins of.
pub(crate) fn wallets_of(
    template: &TransactionTemplate,
    psbt: &PsbtV2,
) -> Result<Vec<MusigExternalWallet>, String> {
    let v0 = psbt
        .to_bitcoin_psbt_with_empty_sp_outputs()
        .map_err(|e| e.to_string())?;
    external_wallets(template, &v0)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        str::FromStr,
    };

    use bitcoin::{
        bip32::{ChildNumber, DerivationPath, Fingerprint},
        hashes::{sha256, Hash},
        key::TweakedPublicKey,
        psbt::raw::{Key, ProprietaryKey},
        secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey},
        Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid,
    };
    use bwk::{
        bwk_coin::{derive_descriptor, Coin, CoinSpendInfo, CoinStatus, KeyChain},
        bwk_descriptor::wallet::WalletDescriptor,
        miniscript::psbt::PsbtExt,
    };
    use bwk_address::{backend::rust_bitcoin::SilentPaymentAddress, sp::Network as SpNetwork};
    use bwk_sp::{
        account::bip375,
        bwk_sign::{
            bwk_descriptor::{descriptor::wpkh, sp_descriptor::SpDescriptor},
            hot_signer::HotSigner,
        },
        bwk_tx::bwk_psbt::{sp::set_sp_v0_output, Output as PsbtOutput, PsbtV2},
        core::SpVersion,
        receiver::{bip352_base_derivation, spend_path},
    };

    use crate::{
        ffi::{self, RustExternalInput, RustSpendVariant, TransactionTemplate},
        keys::{
            hot::{seal_mnemonic, sign_hot, sp_descriptor},
            psbt::inspect_bytes,
            DescriptorEntry, KeyRecord, Password,
        },
        sp_signing::{aggregated, merge, progress, recipient_labels, recipient_of, state},
        spending::{descriptor_coin, sp_coin, Funding},
    };

    pub(crate) const FIRST: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon about";
    pub(crate) const SECOND: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const COIN_SATS: u64 = 100_000;
    const PAID_SATS: u64 = 150_000;
    /// More answers than any of these transactions needs.
    const MAX_ANSWERS: usize = 8;

    /// Adds to `psbt`, its first input and its first output a field nothing here knows and a
    /// proprietary one.
    pub(crate) fn add_foreign_fields(psbt: &mut PsbtV2) {
        let unknown = |value: u8| {
            let key = Key {
                type_value: 0xfb,
                key: vec![1, 2],
            };
            (key, vec![value; 3])
        };
        let proprietary = |value: u8| {
            let key = ProprietaryKey {
                prefix: b"editor".to_vec(),
                subtype: 7,
                key: vec![3],
            };
            (key, vec![value; 5])
        };
        psbt.unknown.extend([unknown(1)]);
        psbt.proprietary.extend([proprietary(1)]);
        psbt.inputs[0].psbt.unknown.extend([unknown(2)]);
        psbt.inputs[0].psbt.proprietary.extend([proprietary(2)]);
        psbt.outputs[0].psbt.unknown.extend([unknown(3)]);
        psbt.outputs[0].psbt.proprietary.extend([proprietary(3)]);
    }

    #[test]
    fn only_an_output_a_template_can_pay_again_is_named() {
        let name = |script: &ScriptBuf| recipient_of(script, Network::Regtest);
        assert_eq!(
            name(&ScriptBuf::new_op_return([1, 2, 0xab])).as_deref(),
            Some("0102ab"),
            "the data of an OP_RETURN, in hex"
        );
        for (script, what) in [
            (ScriptBuf::from_bytes(vec![0x6a]), "no data"),
            (ScriptBuf::new_op_return([]), "empty data"),
            (
                ScriptBuf::from_bytes(vec![0x6a, 1, 2, 1, 3]),
                "two pushes, which one piece of data does not tell",
            ),
            (ScriptBuf::from_bytes(vec![0x51]), "a bare script"),
        ] {
            assert_eq!(name(&script), None, "{what}");
        }
    }

    fn password() -> Password {
        Password::new("password".into())
    }

    /// A seed whose key Reckless holds.
    pub(crate) struct Holder {
        signer: HotSigner,
        record: KeyRecord,
        /// `[origin]xpub` of its BIP32 account.
        pub(crate) account_key: String,
        pub(crate) sp_descriptor: SpDescriptor,
    }

    impl Holder {
        pub(crate) fn new(mnemonic: &str) -> Self {
            let signer =
                HotSigner::new_from_mnemonics(Network::Regtest, mnemonic).expect("hot signer");
            let path = DerivationPath::from_str("m/86'/1'/0'").expect("account path");
            let wpkh = wpkh(signer.xpub(&path)).to_string();
            let account_key = wpkh
                .strip_prefix("wpkh(")
                .and_then(|text| text.split_once("/<0;1>/*)"))
                .expect("a multipath wpkh descriptor")
                .0
                .to_string();
            let (fingerprint, secret) =
                seal_mnemonic(mnemonic, Network::Regtest, password()).expect("sealed seed");
            let mut record = KeyRecord::new(fingerprint, Network::Regtest, "key".into());
            record.secret = Some(secret);
            let sp_descriptor =
                sp_descriptor(&record, Network::Regtest, password()).expect("sp() descriptor");
            let mut holder = Self {
                signer,
                record,
                account_key,
                sp_descriptor,
            };
            holder.knows(&holder.sp_descriptor.to_string());
            holder
        }

        pub(crate) fn fingerprint(&self) -> Fingerprint {
            self.signer.fingerprint()
        }

        pub(crate) fn knows(&mut self, descriptor: &str) {
            self.record.descriptors.push(DescriptorEntry {
                alias: "wallet".into(),
                descriptor: descriptor.into(),
                hmac: None,
                stored: false,
                proof: None,
            });
        }

        /// The silent payment coin of its seed at `vout`.
        fn sp_coin(&self, vout: u32) -> ffi::RustSpendCoin {
            let secp = Secp256k1::new();
            let account = ChildNumber::from_hardened_idx(0).expect("account");
            let spend_key = self
                .signer
                .public_key_at(&spend_path(Network::Regtest, account));
            let tweak = [vout as u8 + 3; 32];
            let output_key = spend_key
                .add_exp_tweak(&secp, &Scalar::from_be_bytes(tweak).expect("tweak"))
                .expect("output key")
                .x_only_public_key()
                .0;
            let coin = coin(
                vout,
                ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(output_key)),
                CoinSpendInfo::Sp { tweak },
            );
            let source = (
                self.fingerprint(),
                DerivationPath::from(bip352_base_derivation(Network::Regtest, account)),
            );
            sp_coin(&coin, ffi::Network::Regtest, spend_key, Some(source)).expect("exported coin")
        }
    }

    fn coin(vout: u32, script_pubkey: ScriptBuf, spend_info: CoinSpendInfo) -> Coin {
        Coin {
            txout: TxOut {
                value: Amount::from_sat(COIN_SATS),
                script_pubkey,
            },
            outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), vout),
            height: Some(100),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: 0,
            spend_info,
        }
    }

    /// The coin at `vout` of the wallet of `text`, as its account exports it.
    pub(crate) fn wallet_coin(text: &str, vout: u32) -> ffi::RustSpendCoin {
        let descriptor = WalletDescriptor::from_str(text).expect("descriptor");
        let derived = derive_descriptor(&descriptor, KeyChain::Receive, 0).expect("derived");
        let coin = coin(
            vout,
            derived.script_pubkey(),
            CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Receive, 0),
                descriptor,
            },
        );
        let funding = Funding {
            context: None,
            coinbase: Some(false),
        };
        descriptor_coin(&coin, ffi::Network::Regtest, &funding).expect("exported coin")
    }

    fn envelope(variant: &RustSpendVariant) -> PsbtV2 {
        PsbtV2::deserialize(&hex::decode(&variant.psbt_v2_hex).expect("hex")).expect("envelope")
    }

    /// The template and the unsigned PSBT spending `own`, a coin of the account, and
    /// `external`, one of another account, to `output`.
    fn joint(
        own: &ffi::RustSpendCoin,
        external: &ffi::RustSpendCoin,
        output: PsbtOutput,
    ) -> (TransactionTemplate, Vec<u8>) {
        let mut psbt = envelope(&own.variants[0]);
        psbt.inputs.extend(envelope(&external.variants[0]).inputs);
        psbt.outputs.push(output);
        let template = TransactionTemplate {
            input_outpoints: vec![own.outpoint.clone()],
            external_inputs: vec![RustExternalInput {
                outpoint: external.outpoint.clone(),
                amount: external.value,
                account: "Savings".into(),
                variant: external.variants[0].clone(),
                registrations: Vec::new(),
            }],
            ..TransactionTemplate::default()
        };
        (template, psbt.serialize().expect("unsigned PSBT"))
    }

    fn plain_output() -> PsbtOutput {
        PsbtOutput {
            amount: Amount::from_sat(PAID_SATS),
            script_pubkey: Some(ScriptBuf::new_p2tr_tweaked(
                TweakedPublicKey::dangerous_assume_tweaked(public_key(0x33).x_only_public_key().0),
            )),
            psbt: bitcoin::psbt::Output::default(),
        }
    }

    fn sp_output() -> PsbtOutput {
        let mut output = PsbtOutput {
            script_pubkey: None,
            ..plain_output()
        };
        set_sp_v0_output(&mut output.psbt, public_key(0x11), public_key(0x22), None);
        output
    }

    fn public_key(byte: u8) -> PublicKey {
        let secret = SecretKey::from_slice(&[byte; 32]).expect("secret key");
        PublicKey::from_secret_key(&Secp256k1::new(), &secret)
    }

    /// Has the keys `state` asks sign, each through `sign`, until none is left. The signed
    /// PSBT and the keys asked, in order, `own` standing for the account's.
    fn sign_all(
        template: &TransactionTemplate,
        mut psbt: Vec<u8>,
        own: &Holder,
        sign: impl Fn(Fingerprint, &ffi::SpSignRequest) -> Vec<u8>,
    ) -> (Vec<u8>, Vec<Fingerprint>) {
        let mut asked = Vec::new();
        for _ in 0..MAX_ANSWERS {
            let left =
                state(template, &psbt, &own.sp_descriptor.to_string()).expect("signing state");
            assert!(!left.elsewhere, "every key is known");
            let Some(request) = left.requests.first() else {
                return (psbt, asked);
            };
            let fingerprint = if request.fingerprint.is_empty() {
                own.fingerprint()
            } else {
                request.fingerprint.parse().expect("fingerprint")
            };
            asked.push(fingerprint);
            let answer = sign(fingerprint, request);
            psbt = merge(template, &psbt, &answer).expect("the answer is merged");
        }
        panic!("still signing after {asked:?}");
    }

    /// The transaction of `psbt`, finalized as the account does.
    fn finalized(template: &TransactionTemplate, psbt: &[u8]) -> Transaction {
        let bytes = aggregated(template, psbt).expect("aggregated signatures");
        let psbt = PsbtV2::deserialize(&bytes).expect("PSBT");
        bip375::verify_signed(&psbt).expect("shares, proofs and scripts agree");
        let mut v0 = psbt
            .into_bitcoin_psbt()
            .expect("every output has its script");
        PsbtExt::finalize_mut(&mut v0, &Secp256k1::verification_only())
            .expect("every input has its signatures");
        v0.extract_tx_unchecked_fee_rate()
    }

    pub(crate) fn hot_answer(holder: &Holder, request: &ffi::SpSignRequest) -> Vec<u8> {
        sign_hot(
            &holder.record,
            Network::Regtest,
            password(),
            &hex::decode(&request.psbt_v2_hex).expect("request"),
            &BTreeMap::new(),
        )
        .expect("hot signature")
    }

    #[test]
    fn taproot_coins_of_two_wallets_are_signed_by_their_own_hot_key() {
        let mut own = Holder::new(FIRST);
        let mut other = Holder::new(SECOND);
        let own_text = format!("tr({}/<0;1>/*)", own.account_key);
        let other_text = format!("tr({}/<0;1>/*)", other.account_key);
        own.knows(&own_text);
        other.knows(&other_text);
        let (template, unsigned) = joint(
            &wallet_coin(&own_text, 0),
            &wallet_coin(&other_text, 1),
            plain_output(),
        );
        let (signed, asked) = sign_all(&template, unsigned, &own, |key, request| {
            let holder = if key == own.fingerprint() {
                &own
            } else {
                &other
            };
            hot_answer(holder, request)
        });
        assert_eq!(
            asked,
            [own.fingerprint(), other.fingerprint()],
            "each key signs once"
        );
        let tx = finalized(&template, &signed);
        assert!(
            tx.input.iter().all(|input| input.witness.len() == 1),
            "both coins are spent by their key path"
        );
    }

    #[test]
    fn each_wallet_gives_its_shares_then_signs() {
        let mut own = Holder::new(FIRST);
        // A key of the account's that signs none of these inputs.
        own.knows(&format!("tr({}/<0;1>/*)", own.account_key));
        let (first, second) = (own.fingerprint(), Holder::new(SECOND).fingerprint());
        for (wallet, asked_for_sp, asked_for_plain) in [
            ("wpkh", vec![second, first, second], vec![first, second]),
            ("tr", vec![second, first, second], vec![first, second]),
            ("sp", vec![second, first, second], vec![first, second]),
            // BIP-352 counts no wsh input: the account's key owes the only share.
            ("wsh", vec![first, second], vec![first, second]),
        ] {
            let mut other = Holder::new(SECOND);
            let key = format!("{}/<0;1>/*", other.account_key);
            let external = match wallet {
                "sp" => other.sp_coin(1),
                "wsh" => wallet_coin(&format!("wsh(pk({key}))"), 1),
                script => wallet_coin(&format!("{script}({key})"), 1),
            };
            let descriptor = external.variants[0].descriptor.clone();
            if !descriptor.is_empty() {
                other.knows(&descriptor);
            }
            for (output, expected) in [
                (sp_output(), &asked_for_sp),
                (plain_output(), &asked_for_plain),
            ] {
                let pays_sp = output.script_pubkey.is_none();
                let (template, unsigned) = joint(&own.sp_coin(0), &external, output);
                if pays_sp {
                    let descriptors = [own.sp_descriptor.clone(), other.sp_descriptor.clone()];
                    let artifacts = inspect_bytes(&unsigned, &descriptors, &Secp256k1::new())
                        .expect("the keys module reads the PSBT");
                    let owners = if wallet == "wsh" {
                        BTreeSet::new()
                    } else {
                        BTreeSet::from([first, second])
                    };
                    assert_eq!(
                        artifacts.sp_share_owners, owners,
                        "the keys module asks the shares of the {wallet} spend to their owners"
                    );
                }
                let (signed, asked) = sign_all(&template, unsigned, &own, |key, request| {
                    hot_answer(if key == first { &own } else { &other }, request)
                });
                assert_eq!(
                    asked, *expected,
                    "keys asked for a {wallet} coin, silent payment output: {pays_sp}"
                );
                let tx = finalized(&template, &signed);
                assert!(
                    tx.input.len() == 2 && tx.input.iter().all(|input| !input.witness.is_empty()),
                    "both inputs are signed next to a {wallet} coin"
                );
            }
        }
    }

    #[test]
    fn descriptions_label_the_address_or_the_silent_payment_output() {
        let own = Holder::new(FIRST);
        let recipient = SilentPaymentAddress::new(
            public_key(0x11),
            public_key(0x22),
            SpNetwork::Regtest,
            SpVersion::V0.as_u8(),
        )
        .expect("silent payment address")
        .to_string();
        let plain = plain_output();
        let address = Address::from_script(
            plain.script_pubkey.as_ref().expect("script"),
            Network::Regtest,
        )
        .expect("address")
        .to_string();
        let paid = |sats: u64| PsbtOutput {
            amount: Amount::from_sat(sats),
            script_pubkey: plain.script_pubkey.clone(),
            ..sp_output()
        };
        let mut psbt = envelope(&own.sp_coin(0).variants[0]);
        // The same recipient twice, the change of the account between.
        psbt.outputs = vec![plain.clone(), paid(20_000), plain.clone(), paid(10_000)];
        let tx = psbt.unsigned_tx().expect("transaction");
        let bytes = psbt.serialize().expect("PSBT");
        let output = |address: &String, amount: u64, label: &str| ffi::Output {
            address: address.clone(),
            amount,
            label: label.into(),
            max: false,
        };
        let labels = |outputs: Vec<ffi::Output>| {
            let template = TransactionTemplate {
                outputs,
                ..TransactionTemplate::default()
            };
            recipient_labels(&template, &bytes, &tx, Network::Regtest).map(|labels| {
                labels
                    .into_iter()
                    .map(|label| (label.kind, label.id, label.text))
                    .collect::<Vec<_>>()
            })
        };
        let vout = |vout: u32| OutPoint::new(tx.compute_txid(), vout).to_string();
        assert_eq!(
            labels(vec![
                output(&address, PAID_SATS, "rent"),
                output(&recipient, 10_000, "coffee"),
                ffi::Output {
                    max: true,
                    ..output(&recipient, 0, "rest")
                },
            ])
            .expect("labels"),
            [
                (ffi::LabelKind::Address, address.clone(), "rent".into()),
                (ffi::LabelKind::Outpoint, vout(3), "coffee".into()),
                (ffi::LabelKind::Outpoint, vout(1), "rest".into()),
            ],
            "each description goes to what its recipient is paid on"
        );
        assert_eq!(
            labels(vec![
                output(&address, PAID_SATS, ""),
                output(&recipient, 10_000, ""),
            ])
            .expect("labels"),
            [],
            "no description, no label"
        );
        let error = labels(vec![output(&recipient, 30_000, "coffee")])
            .expect_err("no output pays that amount");
        assert!(
            error.contains(&recipient),
            "the recipient is named: {error}"
        );
    }

    #[test]
    fn a_musig2_coin_goes_through_its_rounds_next_to_the_accounts() {
        let own = Holder::new(FIRST);
        let other = Holder::new(SECOND);
        let text = format!(
            "tr(musig({},{})/<0;1>/*)",
            own.account_key, other.account_key
        );
        let (template, unsigned) = joint(&own.sp_coin(0), &wallet_coin(&text, 1), plain_output());
        let descriptor = WalletDescriptor::from_str(&text).expect("descriptor");
        // Each signer keeps its nonces from the first round to the second.
        let (signed, asked) = sign_all(&template, unsigned, &own, |key, request| {
            let bytes = hex::decode(&request.psbt_v2_hex).expect("request");
            if request.account.is_empty() {
                return sign_hot(
                    &own.record,
                    Network::Regtest,
                    password(),
                    &bytes,
                    &BTreeMap::new(),
                )
                .expect("the account's signature");
            }
            let holder = if key == own.fingerprint() {
                &own
            } else {
                &other
            };
            let mut psbt = PsbtV2::deserialize(&bytes).expect("request");
            holder
                .signer
                .sign_v2(&mut psbt, &descriptor)
                .expect("MuSig2 round");
            psbt.serialize().expect("answer")
        });
        assert_eq!(
            asked.len(),
            5,
            "the account's signature, then two rounds of two keys: {asked:?}"
        );
        assert_eq!(asked[0], own.fingerprint(), "the account signs first");
        let tx = finalized(&template, &signed);
        assert_eq!(
            tx.input[1].witness.len(),
            1,
            "the MuSig2 coin is spent with one aggregated signature"
        );
    }

    #[test]
    fn a_signed_transaction_waits_for_the_preimage_of_a_path() {
        let own = Holder::new(FIRST);
        let mut other = Holder::new(SECOND);
        let preimage = vec![9; 32];
        let hash = sha256::Hash::hash(&preimage);
        let text = format!(
            "wsh(and_v(v:pk({}/<0;1>/*),sha256({hash})))",
            other.account_key
        );
        other.knows(&text);
        let (template, unsigned) = joint(&own.sp_coin(0), &wallet_coin(&text, 1), plain_output());
        let (signed, asked) = sign_all(&template, unsigned, &own, |key, request| {
            let holder = if key == own.fingerprint() {
                &own
            } else {
                &other
            };
            sign_hot(
                &holder.record,
                Network::Regtest,
                password(),
                &hex::decode(&request.psbt_v2_hex).expect("request"),
                &BTreeMap::new(),
            )
            .expect("hot signature")
        });
        assert_eq!(
            asked,
            [own.fingerprint(), other.fingerprint()],
            "each key signs once"
        );
        let descriptor = own.sp_descriptor.to_string();
        let left = state(&template, &signed, &descriptor).expect("signing state");
        assert!(left.preimages, "signed, the preimage is missing");

        let mut answer = PsbtV2::deserialize(&signed).expect("PSBT");
        answer.inputs[1]
            .psbt
            .sha256_preimages
            .insert(hash, preimage.clone());
        let answer = answer.serialize().expect("PSBT with the preimage");
        let psbt = merge(&template, &signed, &answer).expect("the preimage is merged");
        let left = state(&template, &psbt, &descriptor).expect("signing state");
        assert!(
            !left.preimages && left.requests.is_empty(),
            "nothing is missing"
        );
        let tx = finalized(&template, &psbt);
        assert!(
            tx.input[1].witness.iter().any(|item| item == preimage),
            "the preimage is in the witness"
        );
    }

    #[test]
    fn an_input_of_an_unknown_wallet_waits_for_its_signature_from_elsewhere() {
        let own = Holder::new(FIRST);
        let mut other = Holder::new(SECOND);
        let text = format!("wpkh({}/<0;1>/*)", other.account_key);
        other.knows(&text);
        let (mut template, unsigned) =
            joint(&own.sp_coin(0), &wallet_coin(&text, 1), plain_output());
        // As an imported PSBT states it.
        template.external_inputs.clear();
        let sign = |holder: &Holder, psbt: &[u8]| {
            sign_hot(
                &holder.record,
                Network::Regtest,
                password(),
                psbt,
                &BTreeMap::new(),
            )
            .expect("hot signature")
        };
        let own_signed = |psbt: &[u8]| progress(&template, psbt, false).expect("progress").own;
        let descriptor = own.sp_descriptor.to_string();

        assert!(!own_signed(&unsigned), "nothing is signed yet");
        let first = merge(&template, &unsigned, &sign(&other, &unsigned)).expect("its signature");
        assert!(
            !own_signed(&first),
            "the signature of the other input is not the account's"
        );
        let left = state(&template, &unsigned, &descriptor).expect("signing state");
        assert!(
            left.several && left.elsewhere && left.requests.len() == 1,
            "only the account's key is asked"
        );
        let request = hex::decode(&left.requests[0].psbt_v2_hex).expect("request");
        let psbt = merge(&template, &unsigned, &sign(&own, &request)).expect("own signature");
        assert!(own_signed(&psbt), "the account has nothing left to sign");
        let left = state(&template, &psbt, &descriptor).expect("signing state");
        assert!(
            left.elsewhere && left.requests.is_empty(),
            "the other input still waits"
        );
        let psbt = merge(&template, &psbt, &sign(&other, &unsigned)).expect("imported signature");
        let left = state(&template, &psbt, &descriptor).expect("signing state");
        assert!(
            !left.elsewhere && left.requests.is_empty(),
            "the transaction is signed"
        );
        assert_eq!(
            finalized(&template, &psbt).input.len(),
            2,
            "the transaction is finalized"
        );
    }
}
