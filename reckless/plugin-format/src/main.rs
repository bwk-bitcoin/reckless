//! Keeps the plugin repo.

use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use bitcoin::secp256k1::XOnlyPublicKey;
use clap::{Parser, Subcommand};
use reckless_plugin_format::{
    bundle::{read_file, Contents},
    index::{Index, LIST_VERSION},
    repo,
    signature::Statement,
    trusted::trusted_keys,
};
use serde_json::json;

#[derive(Parser)]
#[command(version, about = "Keeps the plugin repo of Reckless")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Prints what a bundle holds, who signed it and the address a device shows to sign it
    Inspect { bundle: PathBuf },
    /// Adds a signed bundle to the plugin repo
    Add {
        bundle: PathBuf,
        /// Where Reckless downloads it. Without it, the plugin repo has the version but it is
        /// not listed
        url: Option<String>,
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
        /// What is not released too, for the preview of the site: never for Reckless
        #[arg(long)]
        all: bool,
    },
    /// Prints the keys Reckless trusts to review a plugin
    Trusted,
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

fn trust(key: &XOnlyPublicKey) -> &'static str {
    if trusted_keys().contains(key) {
        "trusted"
    } else {
        "not trusted"
    }
}

fn inspect(path: &Path) -> Result<(), String> {
    let contents = Contents::read(&read_file(path)?, None)?;
    let manifest = serde_json::to_string_pretty(&contents.manifest).map_err(|e| e.to_string())?;
    println!("{manifest}");
    println!("digest: {}", contents.digest);
    let Some(signatures) = contents.signatures else {
        println!("not signed");
        let statement = Statement::author(&contents.digest);
        println!("address shown to sign it: {}", statement.address());
        return Ok(());
    };
    let author = signatures.author.key;
    println!("author: {author} ({})", trust(&author));
    for key in signatures.reviewers() {
        println!("reviewer: {key} ({})", trust(&key));
    }
    let statement = Statement::review(&contents.digest, &signatures.author.key);
    println!("address shown to review it: {}", statement.address());
    Ok(())
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Inspect { bundle } => inspect(&bundle)?,
        Command::Add { bundle, url, repo } => {
            let path = repo::add(
                &repo,
                &read_file(&bundle)?,
                url.as_deref().unwrap_or_default(),
            )?;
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
        Command::Index { repo, output, all } => {
            let index = repo::read(&repo)?;
            let index = if all { index } else { index.listed() };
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
