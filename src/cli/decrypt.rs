use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::crypto::Identity;
use crate::secret::DeviceBundle;

pub fn run(secrets_dir: PathBuf, key_file: PathBuf, output_dir: PathBuf) -> Result<()> {
    let bundle_path = if secrets_dir.is_file() {
        secrets_dir
    } else {
        secrets_dir.join("bundle.toml")
    };

    let bundle_contents = fs::read_to_string(&bundle_path)
        .with_context(|| format!("failed to read bundle from {}", bundle_path.display()))?;

    let bundle = DeviceBundle::from_toml(&bundle_contents)?;

    let key_contents = fs::read_to_string(&key_file).context("failed to read device key file")?;

    let identity_toml: Result<Identity, _> = toml::from_str(&key_contents);
    let identity = match identity_toml {
        Ok(id) => id,
        Err(_) => Identity::new_age(key_contents.trim().to_string(), String::new()),
    };

    bundle.decrypt_all(&identity, &output_dir)?;

    let count = bundle.secrets.len();
    println!("decrypted {} secrets to {}", count, output_dir.display());

    for (name, secret) in &bundle.secrets {
        let early = if secret.early_boot {
            " (early-boot)"
        } else {
            ""
        };
        println!("  {}{}", name, early);
    }

    Ok(())
}
