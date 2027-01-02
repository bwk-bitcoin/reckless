//! Signs plugin bundles and keeps the plugin repo.

use std::{
    fs,
    io::stdin,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use reckless_plugin_format::{
    bundle::{read_file, with_signatures, Contents},
    index::{Index, LIST_VERSION},
    repo,
    signature::{author_text, review_text, Signatures, Signed},
    trusted::trusted_keys,
};
use serde_json::json;

/// What is signed to tell a key.
const KEY_TEXT: &str = "Reckless plugin key";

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
    /// Prints the public key of an address of your signing device, which signs to prove it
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

fn prompt(label: &str) -> Result<String, String> {
    eprint!("{label}: ");
    let mut line = String::new();
    stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

/// Asks for the signature of `text`, made by a signing device: no key ever comes here.
fn ask_signature(text: &str) -> Result<Signed, String> {
    eprintln!(
        "Sign this message with your signing device and a native SegWit address:\n\n{text}\n"
    );
    Signed::by_address(text, &prompt("Address")?, &prompt("Signature")?)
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

/// Signs the bundle at `path`: `sign` asks for the signature and answers all the bundle's.
fn sign_bundle(
    path: &Path,
    output: Option<PathBuf>,
    sign: fn(&Contents) -> Result<Signatures, String>,
) -> Result<(), String> {
    let bytes = read_file(path)?;
    let contents = Contents::read(&bytes, None)?;
    println!("{} {}", contents.manifest.id, contents.manifest.version);
    println!("digest: {}", contents.digest);
    let signed = with_signatures(&bytes, &sign(&contents)?)?;
    // Read back: what is written opens, and is the bundle that was signed.
    if Contents::read(&signed, None)?.digest != contents.digest {
        return Err("the signed bundle differs from the one given".into());
    }
    let output = output.unwrap_or_else(|| path.to_path_buf());
    write(&output, &signed)?;
    println!("written: {}", output.display());
    Ok(())
}

fn sign_as_author(contents: &Contents) -> Result<Signatures, String> {
    if contents.signatures.is_some() {
        return Err("the bundle is signed already: sign the one you built".into());
    }
    let signed = ask_signature(&author_text(&contents.digest))?;
    println!("signed by: {}", signed.key);
    Signatures::by_author(&contents.digest, signed)
}

fn sign_as_reviewer(contents: &Contents) -> Result<Signatures, String> {
    let mut signatures = contents
        .signatures
        .clone()
        .ok_or("the author signs the bundle first")?;
    println!("author: {}", signatures.author.key);
    let signed = ask_signature(&review_text(&contents.digest, &signatures.author.key))?;
    println!("signed by: {}", signed.key);
    signatures.review(&contents.digest, signed)?;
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
        Command::Pubkey => println!("{}", ask_signature(KEY_TEXT)?.key),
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
