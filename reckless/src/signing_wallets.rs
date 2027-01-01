//! The wallets a signing attempt spends, each signed on its own.

use std::collections::BTreeMap;

use bitcoin::{
    hashes::Hash,
    psbt::{Input, Psbt},
    OutPoint,
};
use bwk::{
    bwk_descriptor::wallet::WalletDescriptorExt,
    bwk_sign::musig::{aggregate_partial_sigs, musig_status, MusigRound as BwkMusigRound},
    bwk_tx::bwk_psbt::PsbtV2,
};

use crate::{
    coordination::variant_signers,
    ffi::{
        MusigCosignerStatus, MusigExternalPath, MusigExternalWallet, MusigPreimage, MusigRound,
        MusigRoundStatus, Network, RustExternalInput, RustWalletRegistration, TransactionTemplate,
    },
    keys::{
        bridge::{merge_signed_psbt, musig_session_restart},
        musig_sessions::{descriptor, is_musig},
        psbt::ordinary_signature_complete,
    },
    musig::decode_psbt,
};

/// The size of a hash preimage a Miniscript policy takes.
const PREIMAGE_SIZE: usize = 32;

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
        for requirement in &input.variant.required_preimages {
            wallet.preimages.push(MusigPreimage {
                outpoint: input.outpoint.clone(),
                requirement: requirement.clone(),
                known: false,
            });
        }
        let signers: Vec<_> = variant_signers(&input.variant)?
            .iter()
            .map(ToString::to_string)
            .collect();
        for signer in &signers {
            if !wallet.signers.contains(signer) {
                wallet.signers.push(signer.clone());
            }
        }
        let path_id = &input.variant.path_id;
        match wallet
            .paths
            .iter_mut()
            .find(|path| path.path_id == *path_id)
        {
            Some(path) => path.outpoints.push(input.outpoint.clone()),
            None => wallet.paths.push(MusigExternalPath {
                path_id: path_id.clone(),
                outpoints: vec![input.outpoint.clone()],
                signers,
            }),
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
        paths: Vec::new(),
        signers: Vec::new(),
        signers_done: Vec::new(),
        psbt_v2_hex: String::new(),
        round: round_status(Ok(None)),
        preimages: Vec::new(),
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

/// `psbt_v2_hex` with the signatures and the hash preimages of `answer`, the signatures checked
/// one wallet at a time: each has its own MuSig2 round.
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
            return merge_preimages(&signed.psbt_v2_hex, answer);
        }
        let all = merge_signed_psbt(&merged, &signed.psbt_v2_hex);
        if !all.is_ok {
            return Err(all.error);
        }
        merged = all.psbt_v2_hex;
    }
    merge_preimages(&merged, answer)
}

/// `psbt_v2_hex` with the hash preimages `answer`, a PSBT of the same transaction, holds for
/// the scripts it spends.
pub(crate) fn merge_preimages(psbt_v2_hex: &str, answer: &str) -> Result<String, String> {
    let bytes = |text: &str| hex::decode(text).map_err(|e| format!("Invalid PSBT hex: {e}"));
    let parse =
        |bytes: &[u8]| crate::keys::psbt::parse_v2(bytes).map_err(|e| format!("Invalid PSBT: {e}"));
    let answer = bytes(answer)?;
    let given: Vec<Input> = match Psbt::deserialize(&answer) {
        Ok(psbt) => psbt.inputs,
        Err(_) => parse(&answer)?
            .inputs
            .into_iter()
            .map(|input| input.psbt)
            .collect(),
    };
    let mut psbt = parse(&bytes(psbt_v2_hex)?)?;
    let mut added = false;
    for (input, given) in psbt.inputs.iter_mut().zip(&given) {
        added |= take_preimages(&mut input.psbt, given);
    }
    if !added {
        return Ok(psbt_v2_hex.to_string());
    }
    psbt.serialize()
        .map(hex::encode)
        .map_err(|e| format!("Cannot serialize PSBT: {e:?}"))
}

/// Whether `input` gained a preimage of `given`.
fn take_preimages(input: &mut Input, given: &Input) -> bool {
    let scripts: Vec<Vec<u8>> = input
        .witness_script
        .iter()
        .chain(input.tap_scripts.values().map(|(script, _)| script))
        .map(|script| script.to_bytes())
        .collect();
    let mut added = take(
        &mut input.sha256_preimages,
        &given.sha256_preimages,
        &scripts,
    );
    added |= take(
        &mut input.hash256_preimages,
        &given.hash256_preimages,
        &scripts,
    );
    added |= take(
        &mut input.hash160_preimages,
        &given.hash160_preimages,
        &scripts,
    );
    added |= take(
        &mut input.ripemd160_preimages,
        &given.ripemd160_preimages,
        &scripts,
    );
    added
}

/// Adds to `into` those of `given` that match their hash, one `scripts` checks.
fn take<H: Hash + Ord>(
    into: &mut BTreeMap<H, Vec<u8>>,
    given: &BTreeMap<H, Vec<u8>>,
    scripts: &[Vec<u8>],
) -> bool {
    let mut added = false;
    for (hash, preimage) in given {
        let digest = &hash[..];
        let checked = scripts
            .iter()
            .any(|script| script.windows(digest.len()).any(|bytes| bytes == digest));
        if checked
            && preimage.len() == PREIMAGE_SIZE
            && <H as Hash>::hash(preimage) == *hash
            && !into.contains_key::<H>(hash)
        {
            into.insert(*hash, preimage.clone());
            added = true;
        }
    }
    added
}

/// The hashes `input` holds a preimage of, as `RustSpendVariant::required_preimages` spells
/// them.
fn preimages_in(input: &Input) -> Vec<String> {
    fn of<H: Hash + Ord>(kind: &str, preimages: &BTreeMap<H, Vec<u8>>) -> Vec<String> {
        preimages
            .keys()
            .map(|hash| format!("{kind}:{}", hex::encode(&hash[..])))
            .collect()
    }
    let mut held = of("sha256", &input.sha256_preimages);
    held.append(&mut of("hash256", &input.hash256_preimages));
    held.append(&mut of("hash160", &input.hash160_preimages));
    held.append(&mut of("ripemd160", &input.ripemd160_preimages));
    held
}

/// Whether an input of `wallets` waits for a hash preimage, as `update` last read it.
pub(crate) fn waits_for_preimage(wallets: &[MusigExternalWallet]) -> bool {
    wallets
        .iter()
        .any(|wallet| wallet.preimages.iter().any(|preimage| !preimage.known))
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
        wallet.round = wallet_round(&wallet.descriptor, &request);
        wallet.signers_done = signed_external(wallet, &request)?;
        if !wallet.preimages.is_empty() {
            read_preimages(wallet, &request)?;
        }
        wallet.psbt_v2_hex = request;
    }
    Ok(own)
}

/// Tells which of the preimages `wallet` needs `psbt_v2_hex` holds.
fn read_preimages(wallet: &mut MusigExternalWallet, psbt_v2_hex: &str) -> Result<(), String> {
    let psbt = decode_psbt(psbt_v2_hex)?;
    for (txin, input) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
        let outpoint = txin.previous_output.to_string();
        let held = preimages_in(input);
        for preimage in &mut wallet.preimages {
            if preimage.outpoint == outpoint {
                preimage.known = held.contains(&preimage.requirement);
            }
        }
    }
    Ok(())
}

/// The signers of `wallet` who signed `request`, its own, on each of their paths.
fn signed_external(wallet: &MusigExternalWallet, request: &str) -> Result<Vec<String>, String> {
    if wallet.paths.len() < 2 {
        return signed_by(&wallet.signers, request, &wallet.round);
    }
    let mut done = wallet.signers.clone();
    for path in &wallet.paths {
        let request = path_request(request, |outpoint| path.outpoints.contains(outpoint))?;
        let signed = signed_by(
            &path.signers,
            &request,
            &wallet_round(&wallet.descriptor, &request),
        )?;
        done.retain(|signer| !path.signers.contains(signer) || signed.contains(signer));
    }
    Ok(done)
}

/// `psbt_v2_hex` with only the inputs `spent` picks naming their keys: the coins one spend
/// path spends, to tell who signed them. Never what a key is asked to sign: a MuSig2 session
/// covers every coin of its wallet.
pub(crate) fn path_request(
    psbt_v2_hex: &str,
    spent: impl Fn(&String) -> bool,
) -> Result<String, String> {
    let bytes = hex::decode(psbt_v2_hex).map_err(|e| format!("Invalid PSBT hex: {e}"))?;
    let psbt = crate::keys::psbt::parse_v2(&bytes).map_err(|e| format!("Invalid PSBT: {e}"))?;
    request(&psbt, |outpoint| spent(&outpoint.to_string()))
}

/// Where the round of the wallet of descriptor `text` is, none for an empty one.
pub(crate) fn wallet_round(text: &str, psbt_v2_hex: &str) -> MusigRoundStatus {
    if text.is_empty() {
        return round_status(Ok(None));
    }
    round_status(decode_psbt(psbt_v2_hex).and_then(|psbt| {
        musig_status(&psbt, &descriptor(text)?)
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

/// Whether a wallet of `wallets` spends coins on several paths: its MuSig2 round does not tell
/// of the signatures the others need.
pub(crate) fn on_several_paths(wallets: &[MusigExternalWallet]) -> bool {
    wallets.iter().any(|wallet| wallet.paths.len() > 1)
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

/// Retires the MuSig2 nonces the keys of `descriptors` took for `psbt_v2_hex`, which another
/// PSBT replaced. That one is of another attempt: it cannot take those left by a failure.
pub(crate) fn retire_nonces<'a>(
    network: Network,
    descriptors: impl IntoIterator<Item = &'a str>,
    psbt_v2_hex: &str,
) {
    // No nonce is taken before every output has its script.
    if !decode_psbt(psbt_v2_hex).is_ok_and(|psbt| is_musig(&psbt)) {
        return;
    }
    for text in descriptors {
        if !descriptor(text).is_ok_and(|descriptor| descriptor.has_musig()) {
            continue;
        }
        let retired = musig_session_restart(network, text, psbt_v2_hex, psbt_v2_hex);
        if !retired.is_ok {
            log::error!("nonces of a replaced PSBT not retired: {}", retired.error);
        }
    }
}

/// Turns the complete MuSig2 partial signatures of `wallets` into signatures.
pub(crate) fn aggregate(psbt: &mut Psbt, wallets: &[MusigExternalWallet]) -> Result<(), String> {
    for text in musig_descriptors(wallets) {
        aggregate_partial_sigs(psbt, &descriptor(text)?).map_err(|e| e.to_string())?;
    }
    Ok(())
}
