use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::crypto::{AgeBackend, CryptoBackend, Identity};
use crate::error::{Result, WrotaError};

const SECRETS_FILENAME: &str = "secrets.toml";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecretsStore {
    #[serde(default)]
    pub secrets: HashMap<String, SecretEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntry {
    pub ciphertext: String,
}

pub struct SecretManager {
    crypto: AgeBackend,
    store: SecretsStore,
    store_path: Option<std::path::PathBuf>,
}

impl SecretManager {
    pub fn new() -> Self {
        Self {
            crypto: AgeBackend::new(),
            store: SecretsStore::default(),
            store_path: None,
        }
    }

    pub fn load(config: &Config) -> Result<Self> {
        let secrets_dir = config
            .secrets_dir()
            .ok_or_else(|| WrotaError::ConfigNotFound("no config path set".to_string()))?;

        let store_path = secrets_dir.join(SECRETS_FILENAME);
        let store = if store_path.exists() {
            let contents = fs::read_to_string(&store_path)?;
            toml::from_str(&contents)?
        } else {
            SecretsStore::default()
        };

        Ok(Self {
            crypto: AgeBackend::new(),
            store,
            store_path: Some(store_path),
        })
    }

    pub fn save(&self) -> Result<()> {
        let path = self
            .store_path
            .as_ref()
            .ok_or_else(|| WrotaError::ConfigNotFound("no store path set".to_string()))?;

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let contents = toml::to_string_pretty(&self.store)?;
        fs::write(path, contents)?;
        Ok(())
    }

    pub fn set_secret(&mut self, name: &str, value: &[u8], recipients: &[&str]) -> Result<()> {
        if recipients.is_empty() {
            return Err(WrotaError::NoMasterIdentity);
        }

        let ciphertext = self.crypto.encrypt(value, recipients)?;
        let encoded = String::from_utf8(ciphertext)
            .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;

        self.store.secrets.insert(
            name.to_string(),
            SecretEntry {
                ciphertext: encoded,
            },
        );
        Ok(())
    }

    pub fn get_secret(&self, name: &str, identity: &Identity) -> Result<Vec<u8>> {
        let entry = self
            .store
            .secrets
            .get(name)
            .ok_or_else(|| WrotaError::SecretNotFound(name.to_string()))?;

        self.crypto.decrypt(entry.ciphertext.as_bytes(), identity)
    }

    pub fn list_secrets(&self) -> Vec<&str> {
        self.store.secrets.keys().map(|s| s.as_str()).collect()
    }

    #[allow(dead_code)]
    pub fn has_secret(&self, name: &str) -> bool {
        self.store.secrets.contains_key(name)
    }

    pub fn remove_secret(&mut self, name: &str) -> Result<()> {
        self.store
            .secrets
            .remove(name)
            .ok_or_else(|| WrotaError::SecretNotFound(name.to_string()))?;
        Ok(())
    }

    pub fn reencrypt_for_device(
        &self,
        secret_names: &[String],
        device_recipient: &str,
        master_identity: &Identity,
    ) -> Result<HashMap<String, String>> {
        let mut result = HashMap::new();

        for name in secret_names {
            let plaintext = self.get_secret(name, master_identity)?;
            let ciphertext = self.crypto.encrypt(&plaintext, &[device_recipient])?;
            let encoded = String::from_utf8(ciphertext)
                .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;
            result.insert(name.clone(), encoded);
        }

        Ok(result)
    }
}

impl Default for SecretManager {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceBundle {
    pub device: String,
    pub secrets: HashMap<String, BundledSecret>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundledSecret {
    pub ciphertext: String,
    #[serde(default)]
    pub early_boot: bool,
}

impl DeviceBundle {
    pub fn create(
        config: &Config,
        device_name: &str,
        secret_manager: &SecretManager,
        master_identity: &Identity,
    ) -> Result<Self> {
        let device = config.get_device(device_name)?;
        let secret_names = config.device_secrets(device_name)?;

        let reencrypted = secret_manager.reencrypt_for_device(
            &secret_names,
            &device.recipient,
            master_identity,
        )?;

        let mut secrets = HashMap::new();
        for (name, ciphertext) in reencrypted {
            let early_boot = config
                .secret_groups
                .values()
                .filter(|g| g.early_boot)
                .flat_map(|g| &g.secrets)
                .any(|s| s == &name);

            secrets.insert(
                name,
                BundledSecret {
                    ciphertext,
                    early_boot,
                },
            );
        }

        Ok(Self {
            device: device_name.to_string(),
            secrets,
        })
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn from_toml(s: &str) -> Result<Self> {
        Ok(toml::from_str(s)?)
    }

    pub fn decrypt_all(&self, identity: &Identity, output_dir: &Path) -> Result<()> {
        let crypto = AgeBackend::new();
        fs::create_dir_all(output_dir)?;

        for (name, secret) in &self.secrets {
            let plaintext = crypto.decrypt(secret.ciphertext.as_bytes(), identity)?;
            let output_path = output_dir.join(name);
            fs::write(&output_path, plaintext)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&output_path)?.permissions();
                perms.set_mode(0o400);
                fs::set_permissions(&output_path, perms)?;
            }
        }

        Ok(())
    }
}
