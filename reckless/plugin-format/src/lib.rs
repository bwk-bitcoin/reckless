//! The plugin bundle: its archive, its manifest, the admission of its library without
//! running it, and its signatures. Shared by the wallet, the `reckless-plugin` command and
//! the store, so a bundle is read the same way everywhere.

pub mod admission;
pub mod archive;
pub mod bundle;
#[cfg(feature = "download")]
pub mod download;
pub mod index;
pub mod manifest;
#[cfg(feature = "cli")]
pub mod repo;
pub mod signature;
pub mod text;
pub mod trusted;

pub use bitcoin::{
    hashes::{sha256, Hash},
    secp256k1::{self, XOnlyPublicKey},
};
