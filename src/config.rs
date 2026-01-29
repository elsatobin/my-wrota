use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, WrotaError};
use crate::sync::onepassword::OnePasswordConfig;

const CONFIG_FILENAME: &str = "wrota.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase")]
pub enum SyncBackendConfig {
    #[serde(rename = "1password")]
    OnePassword(OnePasswordConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    #[serde(flatten)]
    pub backend: SyncBackendConfig,

    // automatically push new keys to remote when created
    #[serde(default)]
    pub auto_push: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub version: u32,

    #[serde(default = "generate_project_id")]
    pub project_id: String,

    #[serde(default)]
    pub master_recipients: Vec<String>,

    #[serde(default)]
    pub devices: HashMap<String, DeviceConfig>,

    #[serde(default)]
    pub secret_groups: HashMap<String, SecretGroup>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncConfig>,

    #[serde(skip)]
    pub config_path: Option<PathBuf>,
}

fn generate_project_id() -> String {
    use rand::Rng;
    let mut rng = rand::rng();
    let bytes: [u8; 8] = rng.random();
    hex::encode(bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub recipient: String,

    #[serde(default)]
    pub groups: Vec<String>,

    #[serde(default)]
    pub extra_secrets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGroup {
    #[serde(default)]
    pub secrets: Vec<String>,

    #[serde(default)]
    pub early_boot: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            project_id: generate_project_id(),
            master_recipients: Vec::new(),
            devices: HashMap::new(),
            secret_groups: HashMap::new(),
            sync: None,
            config_path: None,
        }
    }
}

impl Config {
    pub fn find_config(start_path: Option<&Path>) -> Option<PathBuf> {
        let start = match start_path {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir().ok()?,
        };

        let mut current = start.as_path();
        loop {
            let candidate = current.join(CONFIG_FILENAME);
            if candidate.exists() {
                return Some(candidate);
            }
            match current.parent() {
                Some(parent) => current = parent,
                None => return None,
            }
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path)
            .map_err(|_| WrotaError::ConfigNotFound(path.display().to_string()))?;

        let mut config: Config = toml::from_str(&contents)?;
        config.config_path = Some(path.to_path_buf());
        Ok(config)
    }

    pub fn load_or_find(path: Option<&Path>) -> Result<Self> {
        let config_path = match path {
            Some(p) => p.to_path_buf(),
            None => Self::find_config(None).ok_or_else(|| {
                WrotaError::ConfigNotFound(
                    "no wrota.toml found in current or parent directories".to_string(),
                )
            })?,
        };
        Self::load(&config_path)
    }

    pub fn save(&self) -> Result<()> {
        let path = self
            .config_path
            .as_ref()
            .ok_or_else(|| WrotaError::ConfigNotFound("no config path set".to_string()))?;
        self.save_to(path)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        let contents = toml::to_string_pretty(self)?;
        fs::write(path, contents)?;
        Ok(())
    }

    pub fn root_dir(&self) -> Option<&Path> {
        self.config_path.as_ref().and_then(|p| p.parent())
    }

    pub fn secrets_dir(&self) -> Option<PathBuf> {
        self.root_dir().map(|p| p.join("secrets"))
    }

    pub fn add_master_recipient(&mut self, recipient: String) {
        if !self.master_recipients.contains(&recipient) {
            self.master_recipients.push(recipient);
        }
    }

    pub fn add_device(&mut self, name: String, recipient: String) -> Result<()> {
        // Validate device name
        crate::keystore::validate_device_name(&name)?;

        if self.devices.contains_key(&name) {
            return Err(WrotaError::DeviceAlreadyExists(name));
        }

        self.devices.insert(
            name,
            DeviceConfig {
                recipient,
                groups: Vec::new(),
                extra_secrets: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn get_device(&self, name: &str) -> Result<&DeviceConfig> {
        self.devices
            .get(name)
            .ok_or_else(|| WrotaError::DeviceNotFound(name.to_string()))
    }

    pub fn device_secrets(&self, device_name: &str) -> Result<Vec<String>> {
        let device = self.get_device(device_name)?;
        let mut secrets = Vec::new();

        for group_name in &device.groups {
            if let Some(group) = self.secret_groups.get(group_name) {
                secrets.extend(group.secrets.clone());
            }
        }

        secrets.extend(device.extra_secrets.clone());
        secrets.sort();
        secrets.dedup();
        Ok(secrets)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_config_roundtrip() {
        let temp = TempDir::new().unwrap();
        let config_path = temp.path().join(CONFIG_FILENAME);

        let mut config = Config::default();
        config.config_path = Some(config_path.clone());
        config.add_master_recipient("age1test123".to_string());
        config
            .add_device("test-device".to_string(), "age1device456".to_string())
            .unwrap();

        config.save().unwrap();

        let loaded = Config::load(&config_path).unwrap();
        assert_eq!(loaded.master_recipients, config.master_recipients);
        assert!(loaded.devices.contains_key("test-device"));
    }
}
