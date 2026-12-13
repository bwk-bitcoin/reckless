//! The plugin's own hot keys: a mnemonic the plugin generated or imported, kept in its
//! private storage, which the host seals like any plugin data. A `HotKey` lives for one
//! signing session, so the nonces of its first MuSig2 round are there for the second.

use std::str::FromStr;

use bwk::{
    bwk_descriptor::{descriptor::Descriptor, wallet::WalletDescriptor},
    bwk_keys::shrincs::bdk::BdkShrincs,
    bwk_sign::{bip39::Mnemonic, hot_signer::HotSigner},
    bwk_tx::bwk_psbt::PsbtV2,
};

use crate::{
    account::issuance,
    ffi::{IssuedKeys, KeyInfo, Network, ShrincsRequest, Signed},
    policy::account_path,
};

pub fn generate_mnemonic() -> String {
    Mnemonic::generate(12)
        .map(|mnemonic| mnemonic.to_string())
        .unwrap_or_default()
}

pub struct HotKey {
    signer: Result<HotSigner, String>,
    network: Network,
}

/// The hot key of `mnemonic` on `network`. Check key_info().is_ok.
pub fn hot_key(network: Network, mnemonic: &str) -> Box<HotKey> {
    let mnemonic = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    let signer = Mnemonic::from_str(&mnemonic)
        .map_err(|e| format!("invalid mnemonic: {e}"))
        .and_then(|_| {
            HotSigner::new_from_mnemonics(network.into(), &mnemonic).map_err(|e| e.to_string())
        });
    Box::new(HotKey { signer, network })
}

impl HotKey {
    /// Its fingerprint and its xpub at account_path().
    pub fn key_info(&self) -> KeyInfo {
        match &self.signer {
            Ok(signer) => match account_path(self.network).parse() {
                Ok(path) => KeyInfo {
                    is_ok: true,
                    error: String::new(),
                    fingerprint: signer.fingerprint().to_string(),
                    xpub: signer.xpub(&path).xkey.to_string(),
                },
                Err(e) => failed_key(format!("{e}")),
            },
            Err(e) => failed_key(e.clone()),
        }
    }

    /// The SHRINCS keys of `request`, hex. Blocks on the SHRINCS keygens: call it off
    /// the GUI thread.
    pub fn issue_shrincs_keys(&self, request: &ShrincsRequest) -> IssuedKeys {
        let issued = self
            .signer
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|signer| {
                signer
                    .issue_shrincs_keys(&BdkShrincs, &issuance(request)?)
                    .map_err(|e| e.to_string())
            });
        match issued {
            Ok(keys) => IssuedKeys {
                is_ok: true,
                error: String::new(),
                keys: keys
                    .iter()
                    .map(|key| hex::encode(key.to_byte_array()))
                    .collect(),
            },
            Err(error) => IssuedKeys {
                is_ok: false,
                error,
                keys: Vec::new(),
            },
        }
    }

    /// Signs the PSBTv2 `psbt`, hex, for the wallet `descriptor`: every leaf the key
    /// can, and for a musig() leaf the step it is at, its nonce then its partial
    /// signature. Blocks on a SHRINCS signature: call it off the GUI thread.
    pub fn sign(&self, descriptor: &str, psbt: &str) -> Signed {
        match self
            .signer
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|signer| {
                let wallet = wallet_descriptor(descriptor)?;
                let mut v0 = decode_psbt(psbt)?
                    .into_bitcoin_psbt()
                    .map_err(|e| format!("{e:?}"))?;
                signer
                    .inner_sign(&mut v0, &wallet)
                    .map_err(|e| e.to_string())?;
                encode_psbt(PsbtV2::from_bitcoin_psbt(v0).map_err(|e| format!("{e:?}"))?)
            }) {
            Ok(psbt) => Signed {
                is_ok: true,
                error: String::new(),
                psbt,
            },
            Err(error) => Signed {
                is_ok: false,
                error,
                psbt: String::new(),
            },
        }
    }
}

fn failed_key(error: String) -> KeyInfo {
    KeyInfo {
        is_ok: false,
        error,
        fingerprint: String::new(),
        xpub: String::new(),
    }
}

pub fn wallet_descriptor(descriptor: &str) -> Result<WalletDescriptor, String> {
    Descriptor::from_str(descriptor)
        .map_err(|e| format!("invalid descriptor: {e}"))?
        .into_miniscript()
        .map_err(|e| format!("not a miniscript descriptor: {e}"))
}

pub fn decode_psbt(psbt: &str) -> Result<PsbtV2, String> {
    let bytes = hex::decode(psbt).map_err(|e| format!("invalid PSBT hex: {e}"))?;
    PsbtV2::deserialize(&bytes).map_err(|e| format!("invalid PSBTv2: {e:?}"))
}

pub fn encode_psbt(psbt: PsbtV2) -> Result<String, String> {
    psbt.serialize()
        .map(hex::encode)
        .map_err(|e| format!("{e:?}"))
}
