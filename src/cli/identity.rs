use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::cli::IdentityCommand;
use crate::config::Config;
use crate::crypto::{AgeBackend, CryptoBackend};
use crate::keystore::KeyStore;

pub fn run(cmd: IdentityCommand) -> Result<()> {
    match cmd {
        IdentityCommand::Add { identity } => add_identity(identity),
        IdentityCommand::Generate { output } => generate_identity(output),
        IdentityCommand::List => list_identities(),
    }
}

fn add_identity(identity: String) -> Result<()> {
    let mut config = Config::load_or_find(None)?;

    let recipient = if identity.starts_with("age1") {
        identity
    } else {
        let path = PathBuf::from(&identity);
        let contents = fs::read_to_string(&path)
            .with_context(|| format!("failed to read identity file: {}", identity))?;

        extract_recipient_from_key_file(&contents)?
    };

    config.add_master_recipient(recipient.clone());
    config.save()?;

    println!("added master recipient: {}", recipient);
    Ok(())
}

fn generate_identity(output: Option<PathBuf>) -> Result<()> {
    let mut config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;
    let crypto = AgeBackend::new();
    let identity = crypto.generate_identity()?;

    let output_path = output.unwrap_or_else(|| keystore.master_key_path());

    keystore.store_master_identity(&identity)?;

    config.add_master_recipient(identity.public_key.clone());
    config.save()?;

    println!("generated master identity");
    println!("  private key: {}", output_path.display());
    println!("  public key: {}", identity.public_key);

    if let Some(sync_config) = &config.sync {
        crate::sync::auto_push_master(sync_config, &identity);
    }

    println!();
    println!("key stored outside project - safe to commit wrota.toml");

    Ok(())
}

fn list_identities() -> Result<()> {
    let config = Config::load_or_find(None)?;

    if config.master_recipients.is_empty() {
        println!("no master identities configured");
        println!("run: wrota identity generate");
        return Ok(());
    }

    println!("master recipients:");
    for recipient in &config.master_recipients {
        println!("  {}", recipient);
    }

    Ok(())
}

fn extract_recipient_from_key_file(contents: &str) -> Result<String> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("# public key: ") {
            return Ok(trimmed.strip_prefix("# public key: ").unwrap().to_string());
        }
    }

    let secret_key = contents.trim();
    let identity: age::x25519::Identity = secret_key
        .parse()
        .map_err(|_| anyhow::anyhow!("failed to parse age identity"))?;

    Ok(identity.to_public().to_string())
}
