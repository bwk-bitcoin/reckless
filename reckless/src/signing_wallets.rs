//! The wallets a signing attempt spends, each signed on its own.

use bitcoin::{OutPoint, Psbt};
use bwk::{
    bwk_descriptor::wallet::WalletDescriptorExt,
    bwk_sign::musig::{aggregate_partial_sigs, musig_status, MusigRound as BwkMusigRound},
    bwk_tx::bwk_psbt::PsbtV2,
};

use crate::{
    coordination::variant_signers,
    ffi::{
        MusigCosignerStatus, MusigExternalWallet, MusigRound, MusigRoundStatus, RustExternalInput,
        RustWalletRegistration, TransactionTemplate,
    },
    keys::{
        bridge::merge_signed_psbt, musig_sessions::descriptor, psbt::ordinary_signature_complete,
    },
    musig::decode_psbt,
};

/// The wallets other than the account's own that `psbt`, the transaction of `template`,
/// spends, the coins of one wallet together. Inputs neither the account nor `template` knows,
/// as an imported PSBT may have, come last with no signer.
pub(crate) fn external_wallets(
    template: &TransactionTemplate,
    psbt: &Psbt,
) -> Result<Vec<MusigExternalWallet>, String> {
    let mut wallets: Vec<MusigExternalWallet> = Vec::new();
    // The spend key tells silent payment wallets apart, which show no descriptor.
    let mut keys: Vec<(&str, &str)> = Vec::new();
    for input in &template.external_inputs {
        let key = (
            input.variant.descriptor.as_str(),
            input.variant.sp_spend_key.as_str(),
        );
        let index = keys
            .iter()
            .position(|known| *known == key)
            .unwrap_or_else(|| {
                keys.push(key);
                wallets.push(MusigExternalWallet {
                    account: input.account.clone(),
                    descriptor: input.variant.descriptor.clone(),
                    registrations: registrations(input),
                    ..unknown_wallet()
                });
                wallets.len() - 1
            });
        let wallet = &mut wallets[index];
        wallet.outpoints.push(input.outpoint.clone());
        for signer in variant_signers(&input.variant)? {
            let signer = signer.to_string();
            if !wallet.signers.contains(&signer) {
                wallet.signers.push(signer);
            }
        }
    }
    // No input is named by a template that leaves the choice to the account.
    if !template.input_outpoints.is_empty() {
        let outpoints: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output.to_string())
            .filter(|outpoint| {
                !template.input_outpoints.contains(outpoint)
                    && !wallets
                        .iter()
                        .any(|wallet| wallet.outpoints.contains(outpoint))
            })
            .collect();
        if !outpoints.is_empty() {
            wallets.push(MusigExternalWallet {
                outpoints,
                ..unknown_wallet()
            });
        }
    }
    Ok(wallets)
}

fn unknown_wallet() -> MusigExternalWallet {
    MusigExternalWallet {
        account: String::new(),
        descriptor: String::new(),
        outpoints: Vec::new(),
        signers: Vec::new(),
        signers_done: Vec::new(),
        psbt_v2_hex: String::new(),
        round: round_status(Ok(None)),
        registrations: Vec::new(),
    }
}

/// How devices know the wallet of `input`: under a name Keys gives it when its account tells
/// none. Nothing for silent payment coins, whose descriptor stays with their account.
fn registrations(input: &RustExternalInput) -> Vec<RustWalletRegistration> {
    let descriptor = &input.variant.descriptor;
    if descriptor.is_empty() {
        return Vec::new();
    }
    let told: Vec<_> = input
        .registrations
        .iter()
        .filter(|wallet| wallet.descriptor == *descriptor)
        .cloned()
        .collect();
    if !told.is_empty() {
        return told;
    }
    vec![RustWalletRegistration {
        descriptor: descriptor.clone(),
        alias: String::new(),
        devices: Vec::new(),
    }]
}

/// `psbt_v2_hex` as the signers of each wallet are asked to sign it, the account's own first:
/// the inputs of the other wallets name no key, so that a round is that of one wallet.
pub(crate) fn requests(
    psbt_v2_hex: &str,
    wallets: &[MusigExternalWallet],
) -> Result<Vec<String>, String> {
    if wallets.is_empty() {
        return Ok(vec![psbt_v2_hex.to_string()]);
    }
    let bytes = hex::decode(psbt_v2_hex).map_err(|e| format!("Invalid PSBT hex: {e}"))?;
    let psbt = crate::keys::psbt::parse_v2(&bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;
    let spends = |wallet: &MusigExternalWallet, outpoint: &OutPoint| {
        wallet.outpoints.contains(&outpoint.to_string())
    };
    let own = request(&psbt, |outpoint| {
        !wallets.iter().any(|wallet| spends(wallet, outpoint))
    });
    let mut requests = vec![own?];
    for wallet in wallets {
        requests.push(request(&psbt, |outpoint| spends(wallet, outpoint))?);
    }
    Ok(requests)
}

fn request(psbt: &PsbtV2, signed: impl Fn(&OutPoint) -> bool) -> Result<String, String> {
    let mut psbt = psbt.clone();
    for input in &mut psbt.inputs {
        if !signed(&input.previous_output) {
            crate::keys::psbt::forget_signers(&mut input.psbt);
        }
    }
    psbt.serialize()
        .map(hex::encode)
        .map_err(|e| format!("Cannot serialize PSBT: {e:?}"))
}

/// `psbt_v2_hex` with the signatures of `answer`, checked one wallet at a time: each has its
/// own MuSig2 round.
pub(crate) fn merge_answer(
    psbt_v2_hex: &str,
    wallets: &[MusigExternalWallet],
    answer: &str,
) -> Result<String, String> {
    let mut merged = psbt_v2_hex.to_string();
    for request in requests(psbt_v2_hex, wallets)? {
        let signed = merge_signed_psbt(&request, answer);
        if !signed.is_ok {
            return Err(signed.error);
        }
        if wallets.is_empty() {
            return Ok(signed.psbt_v2_hex);
        }
        let all = merge_signed_psbt(&merged, &signed.psbt_v2_hex);
        if !all.is_ok {
            return Err(all.error);
        }
        merged = all.psbt_v2_hex;
    }
    Ok(merged)
}

/// Writes what the signers of each of `wallets` are asked to sign of `psbt_v2_hex`, and where
/// their round is. What the account's own are asked.
pub(crate) fn update(
    psbt_v2_hex: &str,
    wallets: &mut [MusigExternalWallet],
) -> Result<String, String> {
    let mut requests = requests(psbt_v2_hex, wallets)?.into_iter();
    let own = requests.next().unwrap_or_default();
    for (wallet, request) in wallets.iter_mut().zip(requests) {
        wallet.round = external_round(wallet, &request);
        wallet.signers_done = signed_by(&wallet.signers, &request, &wallet.round)?;
        wallet.psbt_v2_hex = request;
    }
    Ok(own)
}

fn external_round(wallet: &MusigExternalWallet, psbt_v2_hex: &str) -> MusigRoundStatus {
    if wallet.descriptor.is_empty() {
        return round_status(Ok(None));
    }
    round_status(decode_psbt(psbt_v2_hex).and_then(|psbt| {
        musig_status(&psbt, &descriptor(&wallet.descriptor)?)
            .map(Some)
            .map_err(|e| format!("Failed to read the signing round: {e}"))
    }))
}

/// None for a wallet that signs with no MuSig2.
pub(crate) fn round_status(
    status: Result<Option<bwk::bwk_sign::musig::MusigStatus>, String>,
) -> MusigRoundStatus {
    let mut round = MusigRoundStatus {
        is_ok: true,
        error: String::new(),
        round: MusigRound::NotMusig,
        cosigners: Vec::new(),
    };
    match status {
        Ok(None) => (),
        Ok(Some(status)) => {
            round.round = match status.round {
                BwkMusigRound::NotMusig => MusigRound::NotMusig,
                BwkMusigRound::Nonces => MusigRound::Nonces,
                BwkMusigRound::PartialSigs => MusigRound::PartialSigs,
                BwkMusigRound::Ready => MusigRound::Ready,
            };
            round.cosigners = status
                .cosigners
                .into_iter()
                .map(|cosigner| MusigCosignerStatus {
                    fingerprint: cosigner.fingerprint.to_string(),
                    nonces: cosigner.nonces,
                    partial_sigs: cosigner.partial_sigs,
                    expected: cosigner.expected,
                })
                .collect();
        }
        Err(error) => {
            round.is_ok = false;
            round.error = error;
        }
    }
    round
}

/// Those of `signers` who signed `psbt_v2_hex`, the request of their wallet, at `round`.
pub(crate) fn signed_by(
    signers: &[String],
    psbt_v2_hex: &str,
    round: &MusigRoundStatus,
) -> Result<Vec<String>, String> {
    if !round.is_ok {
        return Err(round.error.clone());
    }
    let psbt = decode_psbt(psbt_v2_hex)?;
    let signed = signers.iter().filter(|signer| {
        match round
            .cosigners
            .iter()
            .find(|cosigner| cosigner.fingerprint.eq_ignore_ascii_case(signer))
        {
            Some(cosigner) => cosigner.expected > 0 && cosigner.partial_sigs == cosigner.expected,
            None => signer
                .parse()
                .is_ok_and(|fingerprint| ordinary_signature_complete(&psbt, fingerprint)),
        }
    });
    Ok(signed.cloned().collect())
}

/// The descriptors of `wallets` signed with MuSig2.
pub(crate) fn musig_descriptors(wallets: &[MusigExternalWallet]) -> Vec<&str> {
    wallets
        .iter()
        .map(|wallet| wallet.descriptor.as_str())
        .filter(|text| {
            !text.is_empty() && descriptor(text).is_ok_and(|descriptor| descriptor.has_musig())
        })
        .collect()
}

/// Turns the complete MuSig2 partial signatures of `wallets` into signatures.
pub(crate) fn aggregate(psbt: &mut Psbt, wallets: &[MusigExternalWallet]) -> Result<(), String> {
    for text in musig_descriptors(wallets) {
        aggregate_partial_sigs(psbt, &descriptor(text)?).map_err(|e| e.to_string())?;
    }
    Ok(())
}
