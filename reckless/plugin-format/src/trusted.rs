//! The reviewers Reckless trusts. Adding one takes a release: the store only disables keys.

use std::sync::LazyLock;

use bitcoin::secp256k1::PublicKey;

/// Public keys of signing devices, as `reckless-plugin pubkey` prints them.
const TRUSTED_KEYS: &[&str] = &[];

static KEYS: LazyLock<Vec<PublicKey>> = LazyLock::new(|| {
    TRUSTED_KEYS
        .iter()
        .filter_map(|key| key.parse().ok())
        .collect()
});

pub fn trusted_keys() -> &'static [PublicKey] {
    &KEYS
}

#[cfg(test)]
mod tests {
    use crate::trusted::{trusted_keys, TRUSTED_KEYS};

    #[test]
    fn every_trusted_key_is_valid() {
        assert_eq!(trusted_keys().len(), TRUSTED_KEYS.len());
    }
}
