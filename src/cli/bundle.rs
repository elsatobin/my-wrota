use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::config::Config;
use crate::keystore::KeyStore;
use crate::secret::{DeviceBundle, SecretManager};

pub fn run(device: String, output: Option<PathBuf>) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;
    let manager = SecretManager::load(&config)?;

    let master_identity = keystore.load_master_identity()
        .context("failed to load master key - run 'wrota identity generate' first")?;

    let bundle = DeviceBundle::create(&config, &device, &manager, &master_identity)?;
    let toml_output = bundle.to_toml()?;

    match output {
        Some(path) => {
            fs::write(&path, &toml_output)
                .with_context(|| format!("failed to write bundle to {}", path.display()))?;
            println!("wrote bundle for {} to {}", device, path.display());
        }
        None => {
            io::stdout().write_all(toml_output.as_bytes())?;
        }
    }

    Ok(())
}
