//! BIP-377 over QR, the plugin's main signing route: the requests of an mr() wallet to
//! a QR signer, and its answers checked against the one request outstanding. Framing
//! the bytes in BBQR is the scanner's and the display's business.
//!
//! A signer advertising the nonce cache (capability bit 8) issues the public nonces of
//! a session ahead of a spend, so its musig() leaves sign in one exchange; the two
//! MuSig2 rounds remain for one without, or without a session that covers the spend.

use std::str::FromStr;

use bip377::{
    backend::{rust_bitcoin::RustBitcoin, Backend},
    ll::{
        decode, encode_request,
        request::{self, ShrincsKeyEntry},
        response::{self, Capabilities},
        types::ShrincsKey,
        Message, MessageType, Request, RequestId, Response, SignResponseKind,
    },
};
use bitcoin::{
    bip32::{DerivationPath, Fingerprint},
    hashes::{sha256, Hash},
    psbt::raw,
};
use bwk::{
    bwk_keys::musig::MusigKey,
    bwk_sign::{
        identity::SignerId,
        musig::slot_infos,
        protocol::{RequestId as HostRequestId, Response as HostResponse},
        qr_musig_host::{
            decode_host_record, encode_host_record, merge_signatures_v2, Issuance, NoncePosition,
            QrMusigHost, QrMusigHostRecord,
        },
        qr_shrincs,
    },
    bwk_tx::bwk_psbt::{
        musig::{set_musig_input_pub_nonce, MusigPubNonce},
        nonce_cache::{
            set_nonce_cache_session, NonceCacheSession, PSBT_GLOBAL_NONCE_CACHE_SESSION,
        },
        PsbtV2,
    },
    miniscript::Descriptor as MsDescriptor,
    persist::{backend::noop::NoopBackend, storage::ram::RamStore},
};

use crate::{
    account::issuance,
    ffi::{AnswerKind, Network, QrAnswer, QrMessage, ShrincsRequest, Signed},
    keys::{decode_psbt, encode_psbt, wallet_descriptor},
    policy::account_path,
};

type NonceHost = QrMusigHost<RamStore<NoopBackend, [u8; SESSION_ID_LEN], QrMusigHostRecord>>;

const SESSION_ID_LEN: usize = 4;

/// A Nonce Preparation outstanding: bwk's QR MuSig host checks the answer against it.
struct NonceIssuance {
    host: NonceHost,
    session_id: [u8; SESSION_ID_LEN],
    signer: SignerId,
}

/// What the next answer has to match.
struct Outstanding {
    id: RequestId,
    message_type: MessageType,
    expected: Expected,
}

/// What the answer to a request is checked against, beyond its id and type.
#[derive(Default)]
struct Expected {
    /// The account path a GetKeys asked the key of.
    xpub_path: Option<DerivationPath>,
    /// The address an Address Verification asked the device to derive.
    address: Option<String>,
    /// The PSBT a Signing request sent, which a signatures-only answer merges into.
    sent: Option<bitcoin::Psbt>,
    /// The alias a Register Descriptor asked for.
    alias: Option<String>,
    nonces: Option<NonceIssuance>,
}

pub struct QrSession {
    network: Network,
    counter: u16,
    outstanding: Option<Outstanding>,
}

pub fn new_qr_session(network: Network) -> Box<QrSession> {
    Box::new(QrSession {
        network,
        counter: 0,
        outstanding: None,
    })
}

impl QrSession {
    /// `RequestId([0, 0])` is reserved for a device's answer to a request it could not
    /// read: the first id is 1 and the counter skips 0 when it wraps.
    fn next_id(&mut self) -> RequestId {
        self.counter = self.counter.wrapping_add(1);
        if self.counter == 0 {
            self.counter = 1;
        }
        RequestId(self.counter.to_be_bytes())
    }

    fn issue(&mut self, body: request::Body, expected: Expected) -> Result<Vec<u8>, String> {
        let id = self.next_id();
        let message_type = body.message_type();
        let message = encode_request(&Request { id, body }).map_err(|e| format!("{e:?}"))?;
        self.outstanding = Some(Outstanding {
            id,
            message_type,
            expected,
        });
        Ok(message)
    }

    /// Registers the wallet `descriptor` on the signer, for a signer that refused a
    /// request of it as unregistered or with an invalid proof of registration.
    pub fn request_register(&mut self, descriptor: &str) -> QrMessage {
        let alias = alias(descriptor);
        let body = request::Body::RegisterDescriptor(request::RegisterDescriptor {
            descriptor_alias: alias.clone(),
            descriptor: Some(request::DescriptorBody::Bip380(descriptor.to_string())),
        });
        message(self.issue(
            body,
            Expected {
                alias: Some(alias),
                ..Expected::default()
            },
        ))
    }

    /// The key of a QR signer at account_path(), with its fingerprint and the
    /// capabilities it advertises.
    pub fn request_xpub(&mut self) -> QrMessage {
        message((|| {
            let path =
                DerivationPath::from_str(&account_path(self.network)).map_err(|e| e.to_string())?;
            let body = request::Body::GetKeys(request::GetKeys {
                keys: vec![RustBitcoin::to_ll_path(&path)],
            });
            self.issue(
                body,
                Expected {
                    xpub_path: Some(path),
                    ..Expected::default()
                },
            )
        })())
    }

    /// The SHRINCS keys of `request` for the wallet `descriptor`, to a device
    /// advertising `capabilities`: one without P2MR and SHRINCS is never asked. The
    /// device may answer a prefix of the range.
    pub fn request_issuance(
        &mut self,
        descriptor: &str,
        proof: &str,
        request: &ShrincsRequest,
        capabilities: u32,
    ) -> QrMessage {
        message((|| {
            let issuance = issuance(request)?;
            let body = qr_shrincs::issue_request(
                Capabilities(capabilities),
                &issuance,
                Some(wallet(descriptor, proof)?),
            )
            .map_err(|e| e.to_string())?;
            self.issue(request::Body::IssueShrincsKeys(body), Expected::default())
        })())
    }

    /// Address Verification version 2: the address at `path` (its multipath position
    /// and child index, `0/<index>`) of the wallet `descriptor`, with the SHRINCS keys
    /// it commits to, each `[fingerprint/path]hex`.
    pub fn request_verify(
        &mut self,
        descriptor: &str,
        proof: &str,
        path: &str,
        address: &str,
        shrincs_keys: &[String],
        capabilities: u32,
    ) -> QrMessage {
        message((|| {
            if !shrincs_keys.is_empty() && !Capabilities(capabilities).supports_shrincs() {
                return Err("the signer does not support SHRINCS keys".into());
            }
            let path = DerivationPath::from_str(&format!("m/{path}"))
                .map_err(|e| format!("invalid address path '{path}': {e}"))?;
            let entries = shrincs_keys
                .iter()
                .map(|entry| shrincs_key_entry(entry))
                .collect::<Result<Vec<_>, _>>()?;
            let body = request::Body::VerifyAddress(request::VerifyAddress {
                descriptor_alias: alias(descriptor),
                derivation_path: RustBitcoin::to_ll_path(&path),
                address: Some(address.to_string()),
                descriptor: Some(request::DescriptorBody::Bip380(descriptor.to_string())),
                proof: proof_bytes(proof)?,
                shrincs_keys: (!entries.is_empty()).then_some(entries),
            });
            self.issue(
                body,
                Expected {
                    address: Some(address.to_string()),
                    ..Expected::default()
                },
            )
        })())
    }

    /// The public nonces of a new nonce cache session of the signer `fingerprint`, for
    /// its musig() keys in the wallet `descriptor` and spends of up to `max_inputs`
    /// inputs.
    pub fn request_nonces(
        &mut self,
        descriptor: &str,
        fingerprint: &str,
        capabilities: u32,
        max_inputs: u32,
    ) -> QrMessage {
        message((|| {
            let fingerprint = Fingerprint::from_str(fingerprint)
                .map_err(|e| format!("invalid fingerprint '{fingerprint}': {e}"))?;
            let issuance = nonce_issuance(descriptor, fingerprint, max_inputs.max(1))?;
            let mut host = NonceHost::from_store(RamStore::empty(
                NoopBackend::new(),
                "nonces",
                |session_id| hex::encode(session_id),
                encode_host_record,
            ));
            let id = self.next_id();
            let signer = SignerId::new(fingerprint.to_string());
            let (session_id, bytes) = host
                .issue_request(
                    signer.clone(),
                    Capabilities(capabilities),
                    id,
                    fingerprint,
                    issuance,
                )
                .map_err(|e| e.to_string())?;
            host.bind_outer_request(HostRequestId::new(u64::from(u16::from_be_bytes(id.0))))
                .map_err(|e| e.to_string())?;
            self.outstanding = Some(Outstanding {
                id,
                message_type: MessageType::NoncePreparation,
                expected: Expected {
                    nonces: Some(NonceIssuance {
                        host,
                        session_id,
                        signer,
                    }),
                    ..Expected::default()
                },
            });
            Ok(bytes)
        })())
    }

    /// A Signing request of the PSBTv2 `psbt`, hex, for the wallet `descriptor`, sent
    /// as v0 and answered with signatures only: ordinary, MuSig2 nonces and partial
    /// signatures, and SHRINCS ones. A device without P2MR is never asked, nor one
    /// without MuSig2 when `musig`, the spend going through a musig() leaf.
    ///
    /// With a `nonce_session` the signer issued (request_nonces()), its nonces placed
    /// by place_nonces(), the PSBT names the session and the signer signs its musig()
    /// leaves in this one exchange.
    pub fn request_sign(
        &mut self,
        descriptor: &str,
        proof: &str,
        psbt: &str,
        capabilities: u32,
        musig: bool,
        nonce_session: &str,
    ) -> QrMessage {
        message((|| {
            let capabilities = Capabilities(capabilities);
            if capabilities.0 & Capabilities::P2MR == 0 {
                return Err("the signer does not support mr() wallets".into());
            }
            if musig && capabilities.0 & Capabilities::MUSIG2 == 0 {
                return Err("the signer has no MuSig2: spend through a backup without it".into());
            }
            let v0 = decode_psbt(psbt)?
                .into_bitcoin_psbt()
                .map_err(|e| format!("{e:?}"))?;
            let mut sent = v0.clone();
            if !nonce_session.is_empty() {
                if capabilities.0 & Capabilities::NONCE_CACHE == 0 {
                    return Err("the signer has no nonce cache".into());
                }
                let (session_id, record) = decode_session(nonce_session)?;
                let session_ref = record
                    .session_ref()
                    .ok_or("the nonce session was never issued")?;
                set_nonce_cache_session(
                    &mut sent,
                    NonceCacheSession {
                        session_id,
                        session_ref,
                    },
                );
            }
            let body = request::Body::Sign(request::Sign {
                descriptors: vec![wallet(descriptor, proof)?],
                psbt: sent.serialize(),
                want_kind: Some(SignResponseKind::Signatures),
                accept_trimmed: false,
            });
            self.issue(
                body,
                Expected {
                    sent: Some(v0),
                    ..Expected::default()
                },
            )
        })())
    }

    /// The device's answer, scanned, to the outstanding request. A payload of another
    /// exchange leaves the request outstanding.
    pub fn answer(&mut self, payload: &[u8]) -> QrAnswer {
        let mut answer = QrAnswer::default();
        match self.read(payload, &mut answer) {
            Ok(()) => {
                answer.is_ok = true;
                self.outstanding = None;
            }
            Err(error) => answer.error = error,
        }
        answer
    }

    fn read(&mut self, payload: &[u8], answer: &mut QrAnswer) -> Result<(), String> {
        let response = match decode(payload).map_err(|e| format!("unreadable answer: {e:?}"))? {
            Message::Response(response) => response,
            Message::Request(_) => return Err("this code is a request, not an answer".into()),
        };
        let outstanding = self
            .outstanding
            .as_mut()
            .ok_or("no request is outstanding")?;
        let Response { id, body } = response;
        if let response::Body::Error(error) = &body {
            if id == outstanding.id || id == RequestId::UNREADABLE_REQUEST {
                answer.refused = true;
                answer.device_code = u8::from(error.error);
                return Err(format!("the signer refused: {}", error.message));
            }
        }
        if id != outstanding.id {
            return Err("this answer is to another request".into());
        }
        if body.message_type() != outstanding.message_type {
            return Err("this answer is to another kind of request".into());
        }
        match body {
            response::Body::Keys(keys) => {
                let path = outstanding
                    .expected
                    .xpub_path
                    .as_ref()
                    .ok_or("no key was asked")?;
                let [key] = keys.keys.as_slice() else {
                    return Err("the signer answered no single key".into());
                };
                let xpub = RustBitcoin::from_ll_xpub(key).map_err(|e| format!("{e:?}"))?;
                answer.kind = AnswerKind::Xpub;
                answer.fingerprint =
                    RustBitcoin::from_ll_fingerprint(&keys.fingerprint).to_string();
                answer.xpub = xpub.to_string();
                answer.path = path.to_string();
                answer.capabilities = keys.capabilities.0 & Capabilities::DEFINED;
                answer.vendor = keys.vendor;
                answer.model = keys.model;
            }
            response::Body::ShrincsKeysIssued(issued) => {
                answer.kind = AnswerKind::ShrincsKeys;
                answer.shrincs_keys = issued.keys.iter().map(|key| hex::encode(key.0)).collect();
            }
            response::Body::AddressUri(uri) => {
                let expected = outstanding
                    .expected
                    .address
                    .as_deref()
                    .ok_or("no address was asked")?;
                answer.kind = AnswerKind::AddressVerified;
                answer.verified = uri_names_address(&uri.uri, expected);
            }
            response::Body::Signed(signed) => {
                let sent = outstanding
                    .expected
                    .sent
                    .clone()
                    .ok_or("no PSBT was sent")?;
                let merged = match signed {
                    response::Signed::Signatures(entries) => merge_signatures_v2(
                        bwk::bwk_tx::bwk_psbt::PsbtV2::from_bitcoin_psbt(sent)
                            .map_err(|e| format!("{e:?}"))?,
                        &entries,
                    )
                    .map_err(|e| format!("invalid signatures: {e}"))?,
                    response::Signed::Psbt(bytes) => {
                        let mut combined = sent;
                        let returned = bitcoin::Psbt::deserialize(&bytes)
                            .map_err(|e| format!("invalid signed PSBT: {e}"))?;
                        combined
                            .combine(returned)
                            .map_err(|e| format!("the signed PSBT is another one: {e}"))?;
                        // The session is used up: no later signer is sent it.
                        combined.unknown.remove(&raw::Key {
                            type_value: PSBT_GLOBAL_NONCE_CACHE_SESSION,
                            key: Vec::new(),
                        });
                        bwk::bwk_tx::bwk_psbt::PsbtV2::from_bitcoin_psbt(combined)
                            .map_err(|e| format!("{e:?}"))?
                    }
                };
                answer.kind = AnswerKind::Signed;
                answer.psbt = encode_psbt(merged)?;
            }
            response::Body::Registration(registration) => {
                let alias = outstanding
                    .expected
                    .alias
                    .as_ref()
                    .ok_or("no registration was asked")?;
                if &registration.descriptor_alias != alias {
                    return Err("this registration is of another wallet".into());
                }
                answer.kind = AnswerKind::Registered;
                answer.registered = registration.registered;
                answer.proof = registration.proof.map(hex::encode).unwrap_or_default();
            }
            response::Body::NoncesPrepared(_) => {
                let nonces = outstanding
                    .expected
                    .nonces
                    .as_mut()
                    .ok_or("no nonces were asked")?;
                nonces
                    .host
                    .accept_response(&HostResponse::Raw {
                        request: HostRequestId::new(u64::from(u16::from_be_bytes(id.0))),
                        signer: nonces.signer.clone(),
                        payload: payload.to_vec(),
                    })
                    .map_err(|e| format!("invalid nonces: {e}"))?;
                let record = nonces
                    .host
                    .record(&nonces.session_id)
                    .map_err(|e| e.to_string())?
                    .ok_or("the nonce session is gone")?;
                let mut session = nonces.session_id.to_vec();
                session.extend(encode_host_record(&record).map_err(|e| e.to_string())?);
                answer.kind = AnswerKind::NoncesPrepared;
                answer.nonce_session = hex::encode(session);
            }
            _ => return Err("an answer to no request this wallet sends".into()),
        }
        Ok(())
    }
}

/// The wallet `descriptor`, its body carried in every request, with the proof of
/// registration `proof`, hex, the signer gave when it registered it, if any.
fn wallet(descriptor: &str, proof: &str) -> Result<request::Descriptor, String> {
    Ok(request::Descriptor {
        alias: alias(descriptor),
        descriptor: Some(request::DescriptorBody::Bip380(descriptor.to_string())),
        proof: proof_bytes(proof)?,
    })
}

fn proof_bytes(proof: &str) -> Result<Option<Vec<u8>>, String> {
    if proof.is_empty() {
        return Ok(None);
    }
    hex::decode(proof)
        .map(Some)
        .map_err(|e| format!("invalid proof of registration: {e}"))
}

/// The nonces a session of `fingerprint` needs for the wallet `descriptor`: its
/// musig() key expressions, by their nonce cache index, the key expressions of the
/// signer counted in leaf order, and its key in them.
fn nonce_issuance(
    descriptor: &str,
    fingerprint: Fingerprint,
    max_inputs: u32,
) -> Result<Issuance, String> {
    let MsDescriptor::Mr(mr) = wallet_descriptor(descriptor)? else {
        return Err("not an mr() descriptor".into());
    };
    let own = mr
        .iter_scripts()
        .flat_map(|(_, ms)| ms.iter_pk())
        .filter(|key| {
            key.plain_keys()
                .iter()
                .any(|plain| plain.master_fingerprint() == fingerprint)
        });
    let mut range: Option<(u32, u32)> = None;
    let mut path: Option<DerivationPath> = None;
    for (index, key) in (0u32..).zip(own) {
        let MusigKey::Musig(musig) = key else {
            continue;
        };
        for cosigner in musig
            .cosigners()
            .iter()
            .filter(|cosigner| cosigner.master_fingerprint() == fingerprint)
        {
            let full = cosigner
                .full_derivation_path()
                .ok_or("a musig() key of the signer has no single path")?;
            if path.as_ref().is_some_and(|known| *known != full) {
                return Err("the signer has musig() keys at several paths".into());
            }
            path = Some(full);
        }
        range = Some(range.map_or((index, index), |(start, _)| (start, index)));
    }
    let ((start, end), path) = range.zip(path).ok_or("the signer has no musig() key")?;
    Ok(Issuance {
        path,
        max_inputs,
        start,
        end,
    })
}

/// A nonce session as request_nonces() answers it: its id, then bwk's record of it.
fn decode_session(text: &str) -> Result<([u8; SESSION_ID_LEN], QrMusigHostRecord), String> {
    let bytes = hex::decode(text).map_err(|e| format!("invalid nonce session: {e}"))?;
    if bytes.len() < SESSION_ID_LEN {
        return Err("invalid nonce session".into());
    }
    let (session_id, record) = bytes.split_at(SESSION_ID_LEN);
    let record = decode_host_record(record).map_err(|e| format!("invalid nonce session: {e}"))?;
    Ok((
        session_id
            .try_into()
            .map_err(|_| "invalid nonce session".to_string())?,
        record,
    ))
}

/// The PSBTv2 `psbt`, hex, with the nonces of the session `nonce_session` the signer
/// `fingerprint` issued placed for each of its musig() signatures, as its first MuSig2
/// round: it signs in one exchange, the session named (request_sign()). An error when
/// the session does not cover the spend, which then takes the two rounds.
pub fn place_nonces(
    descriptor: &str,
    psbt: &str,
    fingerprint: &str,
    nonce_session: &str,
) -> Signed {
    let placed = (|| {
        let fingerprint = Fingerprint::from_str(fingerprint)
            .map_err(|e| format!("invalid fingerprint '{fingerprint}': {e}"))?;
        let (_, record) = decode_session(nonce_session)?;
        if record.signer().as_str() != fingerprint.to_string() {
            return Err("the nonce session is another signer's".to_string());
        }
        let wallet = wallet_descriptor(descriptor)?;
        let mut v0 = decode_psbt(psbt)?
            .into_bitcoin_psbt()
            .map_err(|e| format!("{e:?}"))?;
        let own: Vec<_> = slot_infos(&v0, &wallet)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|info| info.signer.0 == fingerprint)
            .collect();
        if own.is_empty() {
            return Err("the spend has no musig() signature of the signer".into());
        }
        for info in own {
            let position = NoncePosition {
                path: info.signer.1.clone(),
                key_expression_index: u32::try_from(info.key_expression_index)
                    .map_err(|e| e.to_string())?,
                input_index: u32::try_from(info.slot.input_index).map_err(|e| e.to_string())?,
            };
            let nonce = *record
                .nonces()
                .get(&position)
                .ok_or("the nonce session does not cover this spend")?;
            set_musig_input_pub_nonce(
                &mut v0.inputs[info.slot.input_index],
                &MusigPubNonce {
                    participant: info.slot.participant,
                    aggregate: info.slot.aggregate,
                    leaf_hash: info.slot.leaf_hash,
                    nonce,
                },
            );
        }
        encode_psbt(PsbtV2::from_bitcoin_psbt(v0).map_err(|e| format!("{e:?}"))?)
    })();
    match placed {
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

/// A short name of the wallet, the same for the same descriptor.
fn alias(descriptor: &str) -> String {
    let hash = sha256::Hash::hash(descriptor.as_bytes());
    format!("hashcover-{}", &hex::encode(hash.as_byte_array())[..8])
}

/// A SHRINCS key of an address, `[fingerprint/path]hex`: its origin, ending with the
/// key expression's step and the child index, then its 48 bytes.
pub fn shrincs_key_entry(text: &str) -> Result<ShrincsKeyEntry, String> {
    let invalid = || format!("invalid SHRINCS key entry '{text}'");
    let (origin, key) = text
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .ok_or_else(invalid)?;
    let (fingerprint, path) = origin.split_once('/').ok_or_else(invalid)?;
    let fingerprint = Fingerprint::from_str(fingerprint).map_err(|_| invalid())?;
    let path = DerivationPath::from_str(&format!("m/{path}")).map_err(|_| invalid())?;
    let key: [u8; 48] = hex::decode(key)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(invalid)?;
    Ok(ShrincsKeyEntry {
        fingerprint: RustBitcoin::to_ll_fingerprint(&fingerprint),
        derivation_path: RustBitcoin::to_ll_path(&path),
        key: ShrincsKey(key),
    })
}

/// Whether the BIP-321 URI `uri` the device derived names `expected`: the path, in
/// either case for a bech32 address.
pub fn uri_names_address(uri: &str, expected: &str) -> bool {
    let Some(rest) = uri
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("bitcoin:"))
        .map(|_| &uri[8..])
    else {
        return false;
    };
    let path = rest.split_once('?').map_or(rest, |(path, _)| path);
    path == expected || (expected.contains('1') && path.eq_ignore_ascii_case(expected))
}

fn message(payload: Result<Vec<u8>, String>) -> QrMessage {
    match payload {
        Ok(payload) => QrMessage {
            is_ok: true,
            error: String::new(),
            payload,
        },
        Err(error) => QrMessage {
            is_ok: false,
            error,
            payload: Vec::new(),
        },
    }
}

impl Default for QrAnswer {
    fn default() -> Self {
        Self {
            is_ok: false,
            error: String::new(),
            refused: false,
            device_code: 0,
            kind: AnswerKind::None,
            fingerprint: String::new(),
            xpub: String::new(),
            path: String::new(),
            capabilities: 0,
            vendor: String::new(),
            model: String::new(),
            shrincs_keys: Vec::new(),
            verified: false,
            psbt: String::new(),
            registered: false,
            proof: String::new(),
            nonce_session: String::new(),
        }
    }
}
