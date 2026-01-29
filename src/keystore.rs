use std::fs;
use std::path::PathBuf;

use directories::ProjectDirs;

use crate::crypto::Identity;
use crate::error::{Result, WrotaError};

// reserved names that conflict with system files
const RESERVED_DEVICE_NAMES: &[&str] = &["master"];

pub struct KeyStore {
    base_dir: PathBuf,
    project_id: String,
}

pub fn validate_device_name(name: &str) -> Result<()> {
    let name_lower = name.to_lowercase();

    if RESERVED_DEVICE_NAMES.contains(&name_lower.as_str()) {
        return Err(WrotaError::InvalidDeviceName(format!(
            "'{}' is a reserved name",
            name
        )));
    }

    if name.is_empty() {
        return Err(WrotaError::InvalidDeviceName(
            "device name cannot be empty".to_string(),
        ));
    }

    // only allow safe chars for filenames
    if !name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') {
        return Err(WrotaError::InvalidDeviceName(
            "device name must be alphanumeric, underscore, or hyphen".to_string(),
        ));
    }

    Ok(())
}

impl KeyStore {
    pub fn new(project_id: &str) -> Result<Self> {
        let base_dir = Self::default_base_dir()?;
        Ok(Self {
            base_dir,
            project_id: project_id.to_string(),
        })
    }

    #[allow(dead_code)]
    pub fn with_base_dir(base_dir: PathBuf, project_id: &str) -> Self {
        Self {
            base_dir,
            project_id: project_id.to_string(),
        }
    }

    fn default_base_dir() -> Result<PathBuf> {
        // allow overriding via env var for testing
        if let Ok(dir) = std::env::var("WROTA_KEYS_DIR") {
            return Ok(PathBuf::from(dir));
        }

        if let Some(proj_dirs) = ProjectDirs::from("", "", "wrota") {
            Ok(proj_dirs.data_local_dir().to_path_buf())
        } else {
            let home = std::env::var("HOME")
                .map_err(|_| WrotaError::ConfigNotFound("cannot determine home directory".into()))?;
            Ok(PathBuf::from(home).join(".wrota"))
        }
    }

    pub fn project_dir(&self) -> PathBuf {
        self.base_dir.join("keys").join(&self.project_id)
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.project_dir().join("master.key")
    }

    pub fn device_key_path(&self, device_name: &str) -> PathBuf {
        self.project_dir().join(format!("{}.key", device_name))
    }

    pub fn store_master_identity(&self, identity: &Identity) -> Result<()> {
        let dir = self.project_dir();
        fs::create_dir_all(&dir)?;

        let path = self.master_key_path();
        let identity_toml = toml::to_string_pretty(identity)?;
        fs::write(&path, identity_toml)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&path, perms)?;
        }

        Ok(())
    }

    pub fn load_master_identity(&self) -> Result<Identity> {
        let path = self.master_key_path();
        let contents = fs::read_to_string(&path).map_err(|_| WrotaError::NoMasterIdentity)?;

        // try toml, fall back to raw key for backwards compat
        if let Ok(identity) = toml::from_str::<Identity>(&contents) {
            return Ok(identity);
        }
        Ok(Identity::new_age(contents.trim().to_string(), String::new()))
    }

    pub fn store_device_identity(&self, device_name: &str, identity: &Identity) -> Result<()> {
        validate_device_name(device_name)?;

        let dir = self.project_dir();
        fs::create_dir_all(&dir)?;

        let path = self.device_key_path(device_name);
        let identity_toml = toml::to_string_pretty(identity)?;
        fs::write(&path, identity_toml)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&path, perms)?;
        }

        Ok(())
    }

    pub fn load_device_identity(&self, device_name: &str) -> Result<Identity> {
        let path = self.device_key_path(device_name);
        let contents = fs::read_to_string(&path).map_err(|_| {
            WrotaError::DeviceNotFound(format!("key not found for device {}", device_name))
        })?;

        // try toml, fall back to raw key for backwards compat
        if let Ok(identity) = toml::from_str::<Identity>(&contents) {
            return Ok(identity);
        }
        Ok(Identity::new_age(contents.trim().to_string(), String::new()))
    }

    #[allow(dead_code)]
    pub fn list_devices(&self) -> Result<Vec<String>> {
        let dir = self.project_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let mut devices = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(name) = path.file_stem() {
                let name_str = name.to_string_lossy();
                if name_str != "master" && path.extension().is_some_and(|e| e == "key") {
                    devices.push(name_str.to_string());
                }
            }
        }
        devices.sort();
        Ok(devices)
    }

    pub fn has_master_key(&self) -> bool {
        self.master_key_path().exists()
    }

    pub fn has_device_key(&self, device_name: &str) -> bool {
        self.device_key_path(device_name).exists()
    }
}
