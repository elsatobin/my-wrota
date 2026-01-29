use anyhow::{bail, Result};

use crate::cli::SyncCommand;
use crate::config::Config;
use crate::keystore::KeyStore;
use crate::sync::{create_backend, SyncBackend, SyncError};

pub fn run(cmd: SyncCommand) -> Result<()> {
    let config = Config::load_or_find(None)?;

    let sync_config = match &config.sync {
        Some(c) => c,
        None => bail!("no sync backend configured in wrota.toml\n\nadd a [sync] section, e.g.:\n\n[sync]\nbackend = \"1password\"\nvault = \"wrota\""),
    };

    let backend = create_backend(&sync_config.backend)?;
    let keystore = KeyStore::new(&config.project_id)?;

    match cmd {
        SyncCommand::Push {
            device,
            master,
            force,
        } => push_keys(&config, &keystore, backend.as_ref(), device, master, force),
        SyncCommand::Pull {
            device,
            master,
            force,
        } => pull_keys(&config, &keystore, backend.as_ref(), device, master, force),
        SyncCommand::Status => show_status(&config, &keystore, backend.as_ref()),
        SyncCommand::List => list_remote(backend.as_ref()),
        SyncCommand::Delete { device } => delete_key(backend.as_ref(), &device),
        SyncCommand::DeleteMaster => delete_master(backend.as_ref()),
    }
}

fn push_keys(
    config: &Config,
    keystore: &KeyStore,
    backend: &dyn SyncBackend,
    device: Option<String>,
    include_master: bool,
    force: bool,
) -> Result<()> {
    backend.check_connection()?;

    let mut pushed = 0;
    let mut errors = Vec::new();

    if include_master {
        match keystore.load_master_identity() {
            Ok(identity) => match backend.push_master_key(&identity, force) {
                Ok(()) => {
                    println!("✓ pushed master key");
                    pushed += 1;
                }
                Err(SyncError::KeyAlreadyExists(_)) => {
                    println!("• master key already exists (use --force to overwrite)");
                }
                Err(e) => {
                    errors.push(format!("master: {}", e));
                }
            },
            Err(_) => {
                println!("• master key not found locally, skipping");
            }
        }
    }

    let devices: Vec<String> = match device {
        Some(d) => vec![d],
        None => config.devices.keys().cloned().collect(),
    };

    for device_name in devices {
        match keystore.load_device_identity(&device_name) {
            Ok(identity) => match backend.push_device_key(&device_name, &identity, force) {
                Ok(()) => {
                    println!("✓ pushed {}", device_name);
                    pushed += 1;
                }
                Err(SyncError::KeyAlreadyExists(_)) => {
                    println!("• {} already exists (use --force to overwrite)", device_name);
                }
                Err(e) => {
                    errors.push(format!("{}: {}", device_name, e));
                }
            },
            Err(_) => {
                println!("• {} key not found locally, skipping", device_name);
            }
        }
    }

    println!();
    println!("pushed {} key(s) to {}", pushed, backend.name());

    if !errors.is_empty() {
        println!();
        println!("errors:");
        for err in errors {
            println!("  {}", err);
        }
    }

    Ok(())
}

fn pull_keys(
    config: &Config,
    keystore: &KeyStore,
    backend: &dyn SyncBackend,
    device: Option<String>,
    include_master: bool,
    force: bool,
) -> Result<()> {
    backend.check_connection()?;

    let mut pulled = 0;
    let mut errors = Vec::new();

    if include_master {
        if !force && keystore.has_master_key() {
            println!("• master key already exists locally (use --force to overwrite)");
        } else {
            match backend.pull_master_key() {
                Ok(identity) => {
                    keystore.store_master_identity(&identity)?;
                    println!("✓ pulled master key");
                    pulled += 1;
                }
                Err(SyncError::KeyNotFound(_)) => {
                    println!("• master key not found in remote");
                }
                Err(e) => {
                    errors.push(format!("master: {}", e));
                }
            }
        }
    }

    let devices: Vec<String> = match device {
        Some(d) => vec![d],
        None => config.devices.keys().cloned().collect(),
    };

    for device_name in devices {
        if !force && keystore.has_device_key(&device_name) {
            println!(
                "• {} already exists locally (use --force to overwrite)",
                device_name
            );
            continue;
        }

        match backend.pull_device_key(&device_name) {
            Ok(identity) => {
                keystore.store_device_identity(&device_name, &identity)?;
                println!("✓ pulled {}", device_name);
                pulled += 1;
            }
            Err(SyncError::KeyNotFound(_)) => {
                println!("• {} not found in remote", device_name);
            }
            Err(e) => {
                errors.push(format!("{}: {}", device_name, e));
            }
        }
    }

    println!();
    println!("pulled {} key(s) from {}", pulled, backend.name());

    if !errors.is_empty() {
        println!();
        println!("errors:");
        for err in errors {
            println!("  {}", err);
        }
    }

    Ok(())
}

fn show_status(config: &Config, keystore: &KeyStore, backend: &dyn SyncBackend) -> Result<()> {
    backend.check_connection()?;

    println!("sync backend: {}", backend.name());
    println!();

    let local_master = keystore.has_master_key();
    let remote_master = backend.has_master_key().unwrap_or(false);
    print_status("master", local_master, remote_master);

    println!();
    println!("devices:");
    for device_name in config.devices.keys() {
        let local = keystore.has_device_key(device_name);
        let remote = backend.has_device_key(device_name).unwrap_or(false);
        print!("  ");
        print_status(device_name, local, remote);
    }

    Ok(())
}

fn print_status(name: &str, local: bool, remote: bool) {
    let status = match (local, remote) {
        (true, true) => "✓ synced",
        (true, false) => "↑ local only (push to sync)",
        (false, true) => "↓ remote only (pull to sync)",
        (false, false) => "✗ missing",
    };
    println!("{}: {}", name, status);
}

fn list_remote(backend: &dyn SyncBackend) -> Result<()> {
    backend.check_connection()?;

    let keys = backend.list_keys()?;

    if keys.is_empty() {
        println!("no keys found in {}", backend.name());
        return Ok(());
    }

    println!("keys in {}:", backend.name());
    for key in keys {
        if let Some(modified) = key.modified {
            println!("  {} (modified: {})", key.name, modified);
        } else {
            println!("  {}", key.name);
        }
    }

    Ok(())
}

fn delete_key(backend: &dyn SyncBackend, device_name: &str) -> Result<()> {
    backend.check_connection()?;
    backend.delete_device_key(device_name)?;
    println!("deleted {} from {}", device_name, backend.name());
    Ok(())
}

fn delete_master(backend: &dyn SyncBackend) -> Result<()> {
    backend.check_connection()?;
    backend.delete_master_key()?;
    println!("deleted master key from {}", backend.name());
    Ok(())
}
