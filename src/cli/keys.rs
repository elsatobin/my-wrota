use anyhow::Result;

use crate::cli::KeysCommand;
use crate::config::Config;
use crate::keystore::KeyStore;

pub fn run(cmd: KeysCommand) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;

    match cmd {
        KeysCommand::List => list_keys(&config, &keystore),
        KeysCommand::Path { device } => show_path(&keystore, &device),
        KeysCommand::Export { device } => export_key(&keystore, &device),
        KeysCommand::Dir => show_dir(&keystore),
    }
}

fn list_keys(config: &Config, keystore: &KeyStore) -> Result<()> {
    println!("project: {}", config.project_id);
    println!("keystore: {}", keystore.project_dir().display());
    println!();

    if keystore.has_master_key() {
        println!("master: {}", keystore.master_key_path().display());
    } else {
        println!("master: (not generated)");
    }

    println!();
    println!("devices:");
    for name in config.devices.keys() {
        let status = if keystore.has_device_key(name) {
            keystore.device_key_path(name).display().to_string()
        } else {
            "(key not found)".to_string()
        };
        println!("  {}: {}", name, status);
    }

    Ok(())
}

fn show_path(keystore: &KeyStore, device: &str) -> Result<()> {
    let path = keystore.device_key_path(device);
    println!("{}", path.display());
    Ok(())
}

fn export_key(keystore: &KeyStore, device: &str) -> Result<()> {
    let identity = keystore.load_device_identity(device)?;
    print!("{}", identity.private_key.expose_secret());
    Ok(())
}

fn show_dir(keystore: &KeyStore) -> Result<()> {
    println!("{}", keystore.project_dir().display());
    Ok(())
}
