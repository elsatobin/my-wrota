use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::editor::{open_in_editor, SecureTempFile};
use crate::cli::SecretCommand;
use crate::config::{Config, SecretGroup};
use crate::crypto::Identity;
use crate::keystore::KeyStore;
use crate::secret::SecretManager;

pub fn run(cmd: SecretCommand) -> Result<()> {
    match cmd {
        SecretCommand::Set { name, value, file } => set_secret(name, value, file),
        SecretCommand::Get { name, identity } => get_secret(name, identity),
        SecretCommand::List => list_secrets(),
        SecretCommand::Remove { name } => remove_secret(name),
        SecretCommand::Edit { name, identity } => edit_secret(name, identity),
        SecretCommand::New { name } => new_secret(name),
        SecretCommand::Group {
            name,
            secrets,
            early_boot,
        } => create_group(name, secrets, early_boot),
    }
}

fn set_secret(name: String, value: Option<String>, file: Option<PathBuf>) -> Result<()> {
    let config = Config::load_or_find(None)?;
    require_master_recipients(&config)?;

    let secret_value = read_secret_value(value, file)?;

    let mut manager = SecretManager::load(&config)?;
    manager.set_secret(&name, &secret_value, &master_recipients(&config))?;
    manager.save()?;

    println!("set secret: {}", name);
    Ok(())
}

fn get_secret(name: String, identity_path: PathBuf) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let manager = SecretManager::load(&config)?;
    let identity = load_identity_from_file(&identity_path)?;

    let plaintext = manager.get_secret(&name, &identity)?;
    io::stdout().write_all(&plaintext)?;

    Ok(())
}

fn list_secrets() -> Result<()> {
    let config = Config::load_or_find(None)?;
    let manager = SecretManager::load(&config)?;

    let secrets = manager.list_secrets();
    if secrets.is_empty() {
        println!("no secrets configured");
        println!("run: wrota secret set <name>");
        return Ok(());
    }

    println!("secrets:");
    for name in secrets {
        println!("  {}", name);
    }

    if !config.secret_groups.is_empty() {
        println!();
        println!("groups:");
        for (name, group) in &config.secret_groups {
            let early = if group.early_boot { " (early-boot)" } else { "" };
            println!("  {}{}: {}", name, early, group.secrets.join(", "));
        }
    }

    Ok(())
}

fn remove_secret(name: String) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let mut manager = SecretManager::load(&config)?;

    manager.remove_secret(&name)?;
    manager.save()?;

    println!("removed secret: {}", name);
    Ok(())
}

fn edit_secret(name: String, identity_path: Option<PathBuf>) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let mut manager = SecretManager::load(&config)?;
    let identity = resolve_identity(&config, identity_path)?;

    // verify secret exists
    if !manager.list_secrets().contains(&name.as_str()) {
        anyhow::bail!(
            "secret '{}' not found (use 'wrota secret new' to create)",
            name
        );
    }

    let current_value = manager
        .get_secret(&name, &identity)
        .context("failed to decrypt secret (wrong identity?)")?;

    // edit in secure temp file
    let temp_file = SecureTempFile::new(&name, &current_value)?;
    open_in_editor(temp_file.path())?;
    let new_value = temp_file.read()?;

    // check for changes
    if new_value == current_value {
        println!("no changes made");
        return Ok(());
    }

    if new_value.is_empty() {
        anyhow::bail!("secret cannot be empty (use 'wrota secret remove' to delete)");
    }

    // save updated secret
    manager.set_secret(&name, &new_value, &master_recipients(&config))?;
    manager.save()?;

    println!("updated secret: {}", name);
    Ok(())
}

fn new_secret(name: String) -> Result<()> {
    let config = Config::load_or_find(None)?;
    require_master_recipients(&config)?;

    let mut manager = SecretManager::load(&config)?;

    // verify secret doesn't already exist
    if manager.list_secrets().contains(&name.as_str()) {
        anyhow::bail!(
            "secret '{}' already exists (use 'wrota secret edit' to modify)",
            name
        );
    }

    // create in editor
    let temp_file = SecureTempFile::new(&name, b"")?;
    open_in_editor(temp_file.path())?;
    let value = temp_file.read()?;

    if value.is_empty() {
        println!("empty secret, not created");
        return Ok(());
    }

    // save new secret
    manager.set_secret(&name, &value, &master_recipients(&config))?;
    manager.save()?;

    println!("created secret: {}", name);
    Ok(())
}

fn create_group(name: String, secrets: Vec<String>, early_boot: bool) -> Result<()> {
    let mut config = Config::load_or_find(None)?;

    config.secret_groups.insert(
        name.clone(),
        SecretGroup {
            secrets: secrets.clone(),
            early_boot,
        },
    );

    config.save()?;

    let early = if early_boot { " (early-boot)" } else { "" };
    println!("created group: {}{}", name, early);
    println!("  secrets: {}", secrets.join(", "));

    Ok(())
}

fn require_master_recipients(config: &Config) -> Result<()> {
    if config.master_recipients.is_empty() {
        anyhow::bail!("no master recipients configured. run: wrota identity generate");
    }
    Ok(())
}

fn master_recipients(config: &Config) -> Vec<&str> {
    config.master_recipients.iter().map(|s| s.as_str()).collect()
}

fn read_secret_value(value: Option<String>, file: Option<PathBuf>) -> Result<Vec<u8>> {
    match (value, file) {
        (Some(v), _) => Ok(v.into_bytes()),
        (_, Some(f)) => {
            fs::read(&f).with_context(|| format!("failed to read file: {}", f.display()))
        }
        (None, None) => {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .context("failed to read from stdin")?;
            Ok(buf)
        }
    }
}

fn load_identity_from_file(path: &PathBuf) -> Result<Identity> {
    let contents = fs::read_to_string(path).context("failed to read identity file")?;

    // try toml, fall back to raw key for backwards compat
    if let Ok(identity) = toml::from_str::<Identity>(&contents) {
        return Ok(identity);
    }
    Ok(Identity::new_age(contents.trim().to_string(), String::new()))
}

fn resolve_identity(config: &Config, path: Option<PathBuf>) -> Result<Identity> {
    match path {
        Some(p) => load_identity_from_file(&p),
        None => {
            let keystore = KeyStore::new(&config.project_id)?;
            keystore
                .load_master_identity()
                .context("no identity provided and no master key in keystore")
        }
    }
}
