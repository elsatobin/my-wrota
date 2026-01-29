use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::config::Config;
use crate::error::WrotaError;
use crate::keystore::KeyStore;

pub fn run(path: Option<PathBuf>) -> Result<()> {
    let target_dir = match path {
        Some(p) => p,
        None => std::env::current_dir().context("failed to get current directory")?,
    };
    let config_path = target_dir.join("wrota.toml");

    if config_path.exists() {
        return Err(WrotaError::ConfigAlreadyExists(config_path.display().to_string()).into());
    }

    fs::create_dir_all(&target_dir).context("failed to create directory")?;

    let secrets_dir = target_dir.join("secrets");
    fs::create_dir_all(&secrets_dir).context("failed to create secrets directory")?;

    let config = Config {
        config_path: Some(config_path.clone()),
        ..Default::default()
    };
    config.save().context("failed to save config")?;

    let keystore = KeyStore::new(&config.project_id)?;

    println!("initialized wrota at {}", target_dir.display());
    println!("  project id: {}", config.project_id);
    println!("  config: {}", config_path.display());
    println!("  secrets: {}", secrets_dir.display());
    println!("  keystore: {}", keystore.project_dir().display());
    println!();
    println!("keys are stored outside the project - safe to commit wrota.toml");
    println!();
    println!("next steps:");
    println!("  1. add a master identity: wrota identity generate");
    println!("  2. add a device: wrota device new <name>");
    println!("  3. add secrets: wrota secret set <name>");

    Ok(())
}
