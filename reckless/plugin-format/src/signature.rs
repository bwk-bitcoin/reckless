//! Who stands for a bundle: its author, and the reviewers who read it. BIP340 signatures
//! that name the bundle's content, made by signing devices and kept in the bundle itself.

use bitcoin::{
    absolute::LockTime,
    hashes::{sha256, Hash, HashEngine},
    key::TweakedPublicKey,
    secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache},
    transaction::Version,
    Address, Amount, KnownHrp, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn,
    TxOut, Txid, Witness,
};
use serde::{Deserialize, Serialize};

/// The archive entry holding them, the only one the digest leaves out.
pub const SIGNATURES: &str = "signatures.json";
pub(crate) const MAX_SIGNATURES_BYTES: usize = 64 * 1024;
const MAX_REVIEWS: usize = 64;
/// How many bundles one signature covers at most.
pub const MAX_BATCH: usize = 8;

const CONTENT_TAG: &str = "reckless/plugin/content";
const BATCH_TAG: &str = "reckless/plugin/batch";
const AUTHOR_TAG: &str = "reckless/plugin/author";
const REVIEW_TAG: &str = "reckless/plugin/review";

const AMOUNT: Amount = Amount::from_sat(1_000);

/// BIP340's tagged hash.
fn tagged(tag: &str, parts: &[&[u8]]) -> sha256::Hash {
    let tag = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine)
}

/// A file of the bundle, as the digest holds it.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SignedFile {
    path: String,
    size: u64,
    hash: sha256::Hash,
}

impl SignedFile {
    pub(crate) fn new(path: &str, data: &[u8]) -> Self {
        SignedFile {
            path: path.to_string(),
            size: data.len() as u64,
            hash: sha256::Hash::hash(data),
        }
    }
}

/// What identifies a build of a plugin, signed or not: a hash over the path, the size and
/// the SHA-256 of each file, sorted by path.
pub(crate) fn content_digest(mut files: Vec<SignedFile>) -> sha256::Hash {
    files.sort();
    let mut content = Vec::new();
    for file in &files {
        content.extend((file.path.len() as u64).to_le_bytes());
        content.extend(file.path.as_bytes());
        content.extend(file.size.to_le_bytes());
        content.extend(file.hash.as_byte_array());
    }
    tagged(CONTENT_TAG, &[&content])
}

/// What a statement over the bundles of `digests` names: the digest of a bundle alone, a hash
/// over the sorted digests of several, signed at once.
pub fn batch_digest(digests: &[sha256::Hash]) -> Result<sha256::Hash, String> {
    let sorted = sorted(digests)?;
    if let [digest] = sorted[..] {
        return Ok(digest);
    }
    let parts: Vec<&[u8]> = sorted.iter().map(|d| &d.as_byte_array()[..]).collect();
    Ok(tagged(BATCH_TAG, &parts))
}

fn sorted(digests: &[sha256::Hash]) -> Result<Vec<sha256::Hash>, String> {
    let mut sorted = digests.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != digests.len() {
        return Err("the same bundle twice".into());
    }
    if sorted.is_empty() || sorted.len() > MAX_BATCH {
        return Err(format!("one signature covers 1 to {MAX_BATCH} bundles"));
    }
    Ok(sorted)
}

/// What a key signs: a transaction that spends no coin, which every signing device takes. It
/// pays an address that stands for the statement, which the device shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement(sha256::Hash);

impl Statement {
    /// `digest` is that of a bundle, or of a batch, as `batch_digest` gives it.
    pub fn author(digest: &sha256::Hash) -> Self {
        Statement(tagged(AUTHOR_TAG, &[digest.as_byte_array()]))
    }

    /// Holds the author's key: a reviewed bundle cannot be given another author.
    pub fn review(digest: &sha256::Hash, author: &XOnlyPublicKey) -> Self {
        let parts: [&[u8]; 2] = [digest.as_byte_array(), &author.serialize()];
        Statement(tagged(REVIEW_TAG, &parts))
    }

    /// The transaction's one output, of a script that cannot be spent.
    pub fn address(&self) -> Address {
        let script = ScriptBuf::new_op_return(self.0.to_byte_array());
        Address::p2wsh(&script, KnownHrp::Mainnet)
    }

    /// Never valid on the network: no transaction has the id of the one it spends. It pays no
    /// fee, as Coldcard refuses a large one.
    pub fn transaction(&self) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array(self.0.to_byte_array()), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: AMOUNT,
                script_pubkey: self.address().script_pubkey(),
            }],
        }
    }

    /// The coin of `key` the transaction claims to spend.
    pub fn coin(key: &XOnlyPublicKey) -> TxOut {
        TxOut {
            value: AMOUNT,
            script_pubkey: ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(
                *key,
            )),
        }
    }

    fn message(&self, key: &XOnlyPublicKey) -> Option<Message> {
        SighashCache::new(self.transaction())
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[Self::coin(key)]),
                TapSighashType::Default,
            )
            .ok()
            .map(Message::from)
    }
}

/// `key` is the output key of a Taproot address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub key: XOnlyPublicKey,
    pub signature: schnorr::Signature,
    /// The digests of all the bundles the signature covers, sorted. Empty for one alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch: Vec<sha256::Hash>,
}

impl Signed {
    /// A signature over the bundles of `digests`.
    pub fn new(
        key: XOnlyPublicKey,
        signature: schnorr::Signature,
        digests: &[sha256::Hash],
    ) -> Result<Self, String> {
        let mut batch = sorted(digests)?;
        if batch.len() == 1 {
            batch.clear();
        }
        Ok(Signed {
            key,
            signature,
            batch,
        })
    }

    /// What its statement names, when it covers the bundle of `digest`.
    fn named(&self, digest: &sha256::Hash) -> Option<sha256::Hash> {
        if self.batch.is_empty() {
            return Some(*digest);
        }
        let valid = self.batch.len() > 1 && self.batch.is_sorted() && self.batch.contains(digest);
        valid.then(|| batch_digest(&self.batch).ok()).flatten()
    }

    /// Signs the bundle of `digest`, `statement` being what it says of it.
    fn is_valid(
        &self,
        digest: &sha256::Hash,
        statement: impl Fn(&sha256::Hash) -> Statement,
    ) -> bool {
        let message = self
            .named(digest)
            .and_then(|named| statement(&named).message(&self.key));
        message.is_some_and(|message| {
            Secp256k1::verification_only()
                .verify_schnorr(&self.signature, &message, &self.key)
                .is_ok()
        })
    }
}

/// The bundle's `signatures.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signatures {
    pub author: Signed,
    pub reviews: Vec<Signed>,
}

impl Signatures {
    /// Those of a bundle its author signed: `author` is over `Statement::author`.
    pub fn by_author(digest: &sha256::Hash, author: Signed) -> Result<Self, String> {
        let signatures = Signatures {
            author,
            reviews: Vec::new(),
        };
        signatures.check(digest)?;
        Ok(signatures)
    }

    /// Adds `review`, over `Statement::review`.
    pub fn review(&mut self, digest: &sha256::Hash, review: Signed) -> Result<(), String> {
        if self.reviews.iter().any(|r| r.key == review.key) {
            return Err("this key reviewed the bundle already".into());
        }
        if self.reviews.len() == MAX_REVIEWS {
            return Err(format!("the bundle has {MAX_REVIEWS} reviews already"));
        }
        if !review.is_valid(digest, |named| Statement::review(named, &self.author.key)) {
            return Err("the review does not match the bundle".into());
        }
        self.reviews.push(review);
        Ok(())
    }

    /// Refuses them all when one is not valid for `digest`.
    pub fn check(&self, digest: &sha256::Hash) -> Result<(), String> {
        if !self.author.is_valid(digest, Statement::author) {
            return Err("the author's signature does not match the bundle".into());
        }
        if self.reviews.len() > MAX_REVIEWS {
            return Err(format!("more than {MAX_REVIEWS} reviews"));
        }
        let statement = |named: &sha256::Hash| Statement::review(named, &self.author.key);
        for (index, review) in self.reviews.iter().enumerate() {
            if self.reviews[..index].iter().any(|r| r.key == review.key) {
                return Err(format!("two reviews of the key {}", review.key));
            }
            if !review.is_valid(digest, statement) {
                return Err(format!(
                    "the review of the key {} does not match the bundle",
                    review.key
                ));
            }
        }
        Ok(())
    }

    pub fn reviewers(&self) -> Vec<XOnlyPublicKey> {
        self.reviews.iter().map(|review| review.key).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests;
