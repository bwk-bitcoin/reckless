//! The reviewers Reckless trusts. Adding one takes a release: the store only disables keys.

use std::sync::LazyLock;

use bitcoin::secp256k1::XOnlyPublicKey;

/// Keys of signing devices, hex, as the Plugin Signer plugin shows them.
const TRUSTED_KEYS: &[&str] = &["12843ee9739131cff1c1434adfb2c10035529b0923b8142492ce1081dfdb9efa"];

static KEYS: LazyLock<Vec<XOnlyPublicKey>> = LazyLock::new(|| {
    TRUSTED_KEYS
        .iter()
        .filter_map(|key| key.parse().ok())
        .collect()
});

pub fn trusted_keys() -> &'static [XOnlyPublicKey] {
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
