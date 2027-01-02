//! Who stands for a bundle: its author, and the reviewers who read it. Their signing devices
//! sign a text that names the bundle's content, and the bundle itself keeps the signatures.

#[cfg(feature = "cli")]
use std::str::FromStr;

use bitcoin::{
    hashes::{sha256, Hash, HashEngine},
    secp256k1::{ecdsa, Message, PublicKey, Secp256k1},
    sign_message::signed_msg_hash,
};
#[cfg(feature = "cli")]
use bitcoin::{sign_message::MessageSignature, Address};
use serde::{Deserialize, Serialize};

/// The archive entry holding them, the only one the digest leaves out.
pub const SIGNATURES: &str = "signatures.json";
pub(crate) const MAX_SIGNATURES_BYTES: usize = 64 * 1024;
const MAX_REVIEWS: usize = 64;

const CONTENT_TAG: &str = "reckless/plugin/content";

/// BIP340's tagged hash.
fn tagged(tag: &str, content: &[u8]) -> sha256::Hash {
    let tag = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(content);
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
    tagged(CONTENT_TAG, &content)
}

/// What the author signs, one line of plain text: a signing device shows it whole.
pub fn author_text(digest: &sha256::Hash) -> String {
    format!("Reckless plugin author: {digest}")
}

/// Holds the author's key: a reviewed bundle cannot be given another author.
pub fn review_text(digest: &sha256::Hash, author: &PublicKey) -> String {
    format!("Reckless plugin review: {digest}, author {author}")
}

/// A Bitcoin signed message, the one signature every signing device makes of a text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub key: PublicKey,
    pub signature: ecdsa::Signature,
}

impl Signed {
    /// Reads the base64 `signature` of `text` a wallet gives with the `address` that made it.
    #[cfg(feature = "cli")]
    pub fn by_address(text: &str, address: &str, signature: &str) -> Result<Self, String> {
        let address = Address::from_str(address.trim())
            .map_err(|e| format!("the address: {e}"))?
            .assume_checked();
        let signature = MessageSignature::from_base64(signature.trim())
            .map_err(|e| format!("the signature: {e}"))?;
        let key = signature
            .recover_pubkey(&Secp256k1::verification_only(), signed_msg_hash(text))
            .map_err(|e| format!("the signature: {e}"))?
            .inner;
        // Wallets disagree on the header that tells a key is compressed: a device's always is.
        if !address.is_related_to_pubkey(&bitcoin::PublicKey::new(key)) {
            return Err(format!(
                "this is not the signature of the text by {address}"
            ));
        }
        let mut signature = signature.signature.to_standard();
        signature.normalize_s();
        Ok(Signed { key, signature })
    }

    fn is_valid(&self, text: &str) -> bool {
        let message = Message::from_digest(signed_msg_hash(text).to_byte_array());
        Secp256k1::verification_only()
            .verify_ecdsa(&message, &self.signature, &self.key)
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
    /// Those of a bundle its author signed: `author` is over `author_text`.
    pub fn by_author(digest: &sha256::Hash, author: Signed) -> Result<Self, String> {
        let signatures = Signatures {
            author,
            reviews: Vec::new(),
        };
        signatures.check(digest)?;
        Ok(signatures)
    }

    /// Adds `review`, over `review_text`.
    pub fn review(&mut self, digest: &sha256::Hash, review: Signed) -> Result<(), String> {
        if self.reviews.iter().any(|r| r.key == review.key) {
            return Err("this key reviewed the bundle already".into());
        }
        if self.reviews.len() == MAX_REVIEWS {
            return Err(format!("the bundle has {MAX_REVIEWS} reviews already"));
        }
        if !review.is_valid(&review_text(digest, &self.author.key)) {
            return Err("the review does not match the bundle".into());
        }
        self.reviews.push(review);
        Ok(())
    }

    /// Refuses them all when one is not valid for `digest`.
    pub fn check(&self, digest: &sha256::Hash) -> Result<(), String> {
        if !self.author.is_valid(&author_text(digest)) {
            return Err("the author's signature does not match the bundle".into());
        }
        if self.reviews.len() > MAX_REVIEWS {
            return Err(format!("more than {MAX_REVIEWS} reviews"));
        }
        let text = review_text(digest, &self.author.key);
        for (index, review) in self.reviews.iter().enumerate() {
            if self.reviews[..index].iter().any(|r| r.key == review.key) {
                return Err(format!("two reviews of the key {}", review.key));
            }
            if !review.is_valid(&text) {
                return Err(format!(
                    "the review of the key {} does not match the bundle",
                    review.key
                ));
            }
        }
        Ok(())
    }

    pub fn reviewers(&self) -> Vec<PublicKey> {
        self.reviews.iter().map(|review| review.key).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests;
