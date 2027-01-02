//! Signs plugin bundles and keeps the plugin repo.

use std::{
    fs,
    io::{stdin, IsTerminal},
    path::{Path, PathBuf},
    process::ExitCode,
};

use bip39::Mnemonic;
use bitcoin::{
    bip32::{DerivationPath, Xpriv},
    secp256k1::{Keypair, Secp256k1},
    NetworkKind,
};
use clap::{Parser, Subcommand};
use reckless_plugin_format::{
    bundle::{read_file, with_signatures, Contents},
    index::{Index, LIST_VERSION},
    repo,
    signature::Signatures,
    trusted::trusted_keys,
};
use serde_json::json;

/// The key's own path ("PLUG"), which no wallet uses.
const KEY_PATH: &str = "m/1347179847'/0'";
/// 24 words.
const ENTROPY_BYTES: usize = 32;

#[derive(Parser)]
#[command(
    version,
    about = "Signs Reckless plugin bundles and keeps the plugin repo"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Makes a signing key: prints its 24 words and its public key, and keeps nothing
    Keygen,
    /// Prints the public key of the words it asks for
    Pubkey,
    /// Signs a bundle as its author
    Sign {
        bundle: PathBuf,
        /// The signed bundle, in place of `bundle` when not given
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Signs a bundle as a reviewer, once its author signed it
    Review {
        bundle: PathBuf,
        /// The signed bundle, in place of `bundle` when not given
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Prints what a bundle holds and who signed it
    Inspect { bundle: PathBuf },
    /// Adds a signed bundle to the plugin repo
    Add {
        bundle: PathBuf,
        /// Where Reckless downloads it
        url: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Checks the plugin repo
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Downloads and checks the bundles too, and tells what to look at
        #[arg(long)]
        download: bool,
        /// A checkout of the repo before the change: only what differs is downloaded
        #[arg(long, requires = "download")]
        base: Option<PathBuf>,
    },
    /// Writes the list of plugins, as the store serves it
    Index {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Standard output when not given
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Prints the keys Reckless trusts to review a plugin
    Trusted,
}

fn keypair(words: &Mnemonic) -> Result<Keypair, String> {
    let secp = Secp256k1::new();
    let path: DerivationPath = KEY_PATH
        .parse()
        .map_err(|e| format!("the key's path: {e}"))?;
    Xpriv::new_master(NetworkKind::Main, &words.to_seed(""))
        .and_then(|master| master.derive_priv(&secp, &path))
        .map(|key| key.to_keypair(&secp))
        .map_err(|e| format!("the key of these words: {e}"))
}

/// Asks for the words of the signing key, hidden, or reads them from a pipe.
fn ask_key() -> Result<Keypair, String> {
    let text = if stdin().is_terminal() {
        rpassword::prompt_password("Words of the signing key: ").map_err(|e| e.to_string())?
    } else {
        let mut text = String::new();
        stdin().read_line(&mut text).map_err(|e| e.to_string())?;
        text
    };
    let words = Mnemonic::parse(text.trim()).map_err(|e| format!("the words: {e}"))?;
    keypair(&words)
}

/// Writes `bytes` whole or not at all.
fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut name = path.as_os_str().to_os_string();
    name.push(".part");
    let part = PathBuf::from(name);
    fs::write(&part, bytes)
        .and_then(|()| fs::rename(&part, path))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Signs the bundle at `path` with what `sign` makes of it and of the key asked for.
fn sign_bundle(
    path: &Path,
    output: Option<PathBuf>,
    sign: fn(&Contents, &Keypair) -> Result<Signatures, String>,
) -> Result<(), String> {
    let bytes = read_file(path)?;
    let contents = Contents::read(&bytes, None)?;
    println!("{} {}", contents.manifest.id, contents.manifest.version);
    println!("digest: {}", contents.digest);
    let key = ask_key()?;
    let signed = with_signatures(&bytes, &sign(&contents, &key)?)?;
    // Read back: what is written opens, and is the bundle that was signed.
    if Contents::read(&signed, None)?.digest != contents.digest {
        return Err("the signed bundle differs from the one given".into());
    }
    let output = output.unwrap_or_else(|| path.to_path_buf());
    write(&output, &signed)?;
    println!("signed by: {}", key.x_only_public_key().0);
    println!("written: {}", output.display());
    Ok(())
}

fn sign_as_author(contents: &Contents, key: &Keypair) -> Result<Signatures, String> {
    if contents.signatures.is_some() {
        return Err("the bundle is signed already: sign the one you built".into());
    }
    Ok(Signatures::by_author(&contents.digest, key))
}

fn sign_as_reviewer(contents: &Contents, key: &Keypair) -> Result<Signatures, String> {
    let mut signatures = contents
        .signatures
        .clone()
        .ok_or("the author signs the bundle first")?;
    signatures.review(&contents.digest, key)?;
    Ok(signatures)
}

fn inspect(path: &Path) -> Result<(), String> {
    let contents = Contents::read(&read_file(path)?, None)?;
    let manifest = serde_json::to_string_pretty(&contents.manifest).map_err(|e| e.to_string())?;
    println!("{manifest}");
    println!("digest: {}", contents.digest);
    let Some(signatures) = contents.signatures else {
        println!("not signed");
        return Ok(());
    };
    println!("author: {}", signatures.author.key);
    for key in signatures.reviewers() {
        let trusted = if trusted_keys().contains(&key) {
            "trusted"
        } else {
            "not trusted"
        };
        println!("reviewer: {key} ({trusted})");
    }
    Ok(())
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Keygen => {
            let mut entropy = [0; ENTROPY_BYTES];
            getrandom::getrandom(&mut entropy).map_err(|e| e.to_string())?;
            let words = Mnemonic::from_entropy(&entropy).map_err(|e| e.to_string())?;
            println!("words: {words}");
            println!("public key: {}", keypair(&words)?.x_only_public_key().0);
            println!("Write the words down: nothing is kept. Never use them for a wallet.");
        }
        Command::Pubkey => println!("{}", ask_key()?.x_only_public_key().0),
        Command::Sign { bundle, output } => sign_bundle(&bundle, output, sign_as_author)?,
        Command::Review { bundle, output } => sign_bundle(&bundle, output, sign_as_reviewer)?,
        Command::Inspect { bundle } => inspect(&bundle)?,
        Command::Add { bundle, url, repo } => {
            let path = repo::add(&repo, &read_file(&bundle)?, &url)?;
            println!("written: {}", path.display());
        }
        Command::Check {
            repo,
            download,
            base,
        } => {
            let index = repo::read(&repo)?;
            if download {
                let base = match base {
                    Some(base) => repo::read(&base)?,
                    None => Index::default(),
                };
                println!("{}", repo::check_changes(&index, &base)?);
            }
        }
        Command::Index { repo, output } => {
            let index = repo::read(&repo)?;
            let list = json!({ "version": LIST_VERSION, "plugins": index.plugins });
            let text = list.to_string();
            match output {
                Some(output) => write(&output, text.as_bytes())?,
                None => println!("{text}"),
            }
        }
        Command::Trusted => {
            for key in trusted_keys() {
                println!("{key}");
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
