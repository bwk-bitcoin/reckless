//! Who stands for a bundle: its author, and the reviewers who read it. BIP340 signatures
//! over the bundle's content, kept in the bundle itself.

use bitcoin::{
    hashes::{sha256, Hash, HashEngine},
    secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey},
};
use serde::{Deserialize, Serialize};

/// The archive entry holding them, the only one the digest leaves out.
pub const SIGNATURES: &str = "signatures.json";
pub(crate) const MAX_SIGNATURES_BYTES: usize = 64 * 1024;
const MAX_REVIEWS: usize = 64;

const CONTENT_TAG: &str = "reckless/plugin/content";
const AUTHOR_TAG: &str = "reckless/plugin/author";
const REVIEW_TAG: &str = "reckless/plugin/review";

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

fn author_message(digest: &sha256::Hash) -> Message {
    Message::from_digest(tagged(AUTHOR_TAG, &[digest.as_byte_array()]).to_byte_array())
}

/// Holds the author's key: a reviewed bundle cannot be given another author.
fn review_message(digest: &sha256::Hash, author: &XOnlyPublicKey) -> Message {
    let parts: [&[u8]; 2] = [digest.as_byte_array(), &author.serialize()];
    Message::from_digest(tagged(REVIEW_TAG, &parts).to_byte_array())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub key: XOnlyPublicKey,
    pub signature: schnorr::Signature,
}

impl Signed {
    fn new(message: &Message, pair: &Keypair) -> Self {
        Signed {
            key: pair.x_only_public_key().0,
            signature: Secp256k1::signing_only().sign_schnorr_no_aux_rand(message, pair),
        }
    }

    fn is_valid(&self, message: &Message) -> bool {
        Secp256k1::verification_only()
            .verify_schnorr(&self.signature, message, &self.key)
            .is_ok()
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
    /// Signs as the author.
    pub fn by_author(digest: &sha256::Hash, author: &Keypair) -> Self {
        Signatures {
            author: Signed::new(&author_message(digest), author),
            reviews: Vec::new(),
        }
    }

    /// Adds the review of `reviewer`.
    pub fn review(&mut self, digest: &sha256::Hash, reviewer: &Keypair) -> Result<(), String> {
        let signed = Signed::new(&review_message(digest, &self.author.key), reviewer);
        if self.reviews.iter().any(|review| review.key == signed.key) {
            return Err("this key reviewed the bundle already".into());
        }
        if self.reviews.len() == MAX_REVIEWS {
            return Err(format!("the bundle has {MAX_REVIEWS} reviews already"));
        }
        self.reviews.push(signed);
        Ok(())
    }

    /// Refuses them all when one is not valid for `digest`.
    pub fn check(&self, digest: &sha256::Hash) -> Result<(), String> {
        if !self.author.is_valid(&author_message(digest)) {
            return Err("the author's signature does not match the bundle".into());
        }
        if self.reviews.len() > MAX_REVIEWS {
            return Err(format!("more than {MAX_REVIEWS} reviews"));
        }
        let message = review_message(digest, &self.author.key);
        for (index, review) in self.reviews.iter().enumerate() {
            if self.reviews[..index].iter().any(|r| r.key == review.key) {
                return Err(format!("two reviews of the key {}", review.key));
            }
            if !review.is_valid(&message) {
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
mod tests;
