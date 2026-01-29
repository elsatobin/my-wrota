use std::process::Command;

use serde::{Deserialize, Serialize};

use super::backend::{RemoteKeyInfo, SyncBackend, SyncError, SyncResult};
use crate::crypto::{Identity, IdentityKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnePasswordConfig {
    pub vault: String,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub item_prefix: Option<String>,
}

impl Default for OnePasswordConfig {
    fn default() -> Self {
        Self {
            vault: "wrota".to_string(),
            account: None,
            item_prefix: None,
        }
    }
}

pub struct OnePasswordBackend {
    config: OnePasswordConfig,
}

impl OnePasswordBackend {
    pub fn new(config: OnePasswordConfig) -> Self {
        Self { config }
    }

    fn item_title(&self, key_name: &str) -> String {
        match &self.config.item_prefix {
            Some(prefix) => format!("{}-{}", prefix, key_name),
            None => format!("wrota-{}", key_name),
        }
    }

    fn run_op(&self, args: &[&str]) -> SyncResult<String> {
        let mut cmd = Command::new("op");
        cmd.args(args);

        if let Some(account) = &self.config.account {
            cmd.args(["--account", account]);
        }

        let output = cmd.output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SyncError::CliNotFound("op".to_string())
            } else {
                SyncError::BackendError(format!("failed to execute op: {}", e))
            }
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("not signed in") || stderr.contains("session expired") {
                return Err(SyncError::AuthFailed(
                    "1Password session expired, run 'op signin'".to_string(),
                ));
            }
            if stderr.contains("isn't an item") || stderr.contains("not found") {
                return Err(SyncError::KeyNotFound(stderr.to_string()));
            }
            if stderr.contains("already exists") {
                return Err(SyncError::KeyAlreadyExists(stderr.to_string()));
            }
            return Err(SyncError::BackendError(stderr.to_string()));
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn get_item(&self, title: &str) -> SyncResult<OpItem> {
        let output = self.run_op(&[
            "item",
            "get",
            title,
            "--vault",
            &self.config.vault,
            "--format",
            "json",
        ])?;

        serde_json::from_str(&output)
            .map_err(|e| SyncError::SerializationError(format!("failed to parse item: {}", e)))
    }

    fn create_item(&self, title: &str, identity: &Identity) -> SyncResult<()> {
        let kind_str = match identity.kind {
            IdentityKind::Age => "age",
            IdentityKind::Ssh => "ssh",
        };

        self.run_op(&[
            "item",
            "create",
            "--category",
            "Secure Note",
            "--title",
            title,
            "--vault",
            &self.config.vault,
            &format!("private_key[password]={}", identity.private_key.expose_secret()),
            &format!("public_key[text]={}", identity.public_key),
            &format!("kind[text]={}", kind_str),
        ])?;

        Ok(())
    }

    fn update_item(&self, title: &str, identity: &Identity) -> SyncResult<()> {
        let kind_str = match identity.kind {
            IdentityKind::Age => "age",
            IdentityKind::Ssh => "ssh",
        };

        self.run_op(&[
            "item",
            "edit",
            title,
            "--vault",
            &self.config.vault,
            &format!("private_key[password]={}", identity.private_key.expose_secret()),
            &format!("public_key[text]={}", identity.public_key),
            &format!("kind[text]={}", kind_str),
        ])?;

        Ok(())
    }

    fn delete_item(&self, title: &str) -> SyncResult<()> {
        self.run_op(&["item", "delete", title, "--vault", &self.config.vault])?;
        Ok(())
    }

    fn item_exists(&self, title: &str) -> SyncResult<bool> {
        match self.get_item(title) {
            Ok(_) => Ok(true),
            Err(SyncError::KeyNotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn item_to_identity(&self, item: &OpItem) -> SyncResult<Identity> {
        let private_key = item
            .get_field("private_key")
            .ok_or_else(|| SyncError::SerializationError("missing private_key field".to_string()))?;

        let public_key = item
            .get_field("public_key")
            .ok_or_else(|| SyncError::SerializationError("missing public_key field".to_string()))?;

        let kind_str = item.get_field("kind").unwrap_or_else(|| "age".to_string());

        let kind = match kind_str.as_str() {
            "ssh" => IdentityKind::Ssh,
            _ => IdentityKind::Age,
        };

        Ok(Identity {
            kind,
            private_key: crate::crypto::identity::PrivateKey::new(private_key),
            public_key,
        })
    }
}

impl SyncBackend for OnePasswordBackend {
    fn name(&self) -> &str {
        "1password"
    }

    fn check_connection(&self) -> SyncResult<()> {
        self.run_op(&["vault", "list", "--format", "json"])?;
        Ok(())
    }

    fn push_device_key(
        &self,
        device_name: &str,
        identity: &Identity,
        overwrite: bool,
    ) -> SyncResult<()> {
        let title = self.item_title(device_name);

        if self.item_exists(&title)? {
            if overwrite {
                self.update_item(&title, identity)
            } else {
                Err(SyncError::KeyAlreadyExists(device_name.to_string()))
            }
        } else {
            self.create_item(&title, identity)
        }
    }

    fn push_master_key(&self, identity: &Identity, overwrite: bool) -> SyncResult<()> {
        self.push_device_key("master", identity, overwrite)
    }

    fn pull_device_key(&self, device_name: &str) -> SyncResult<Identity> {
        let title = self.item_title(device_name);
        let item = self.get_item(&title).map_err(|e| match e {
            SyncError::KeyNotFound(_) => SyncError::KeyNotFound(device_name.to_string()),
            other => other,
        })?;
        self.item_to_identity(&item)
    }

    fn pull_master_key(&self) -> SyncResult<Identity> {
        self.pull_device_key("master")
    }

    fn list_keys(&self) -> SyncResult<Vec<RemoteKeyInfo>> {
        let prefix = self.config.item_prefix.as_deref().unwrap_or("wrota");
        let output = self.run_op(&[
            "item",
            "list",
            "--vault",
            &self.config.vault,
            "--format",
            "json",
        ])?;

        let items: Vec<OpItemSummary> = serde_json::from_str(&output)
            .map_err(|e| SyncError::SerializationError(format!("failed to parse items: {}", e)))?;

        let keys = items
            .into_iter()
            .filter(|item| item.title.starts_with(&format!("{}-", prefix)))
            .map(|item| {
                let name = item
                    .title
                    .strip_prefix(&format!("{}-", prefix))
                    .unwrap_or(&item.title)
                    .to_string();
                RemoteKeyInfo {
                    name,
                    modified: item.updated_at,
                    remote_id: Some(item.id),
                }
            })
            .collect();

        Ok(keys)
    }

    fn has_device_key(&self, device_name: &str) -> SyncResult<bool> {
        let title = self.item_title(device_name);
        self.item_exists(&title)
    }

    fn has_master_key(&self) -> SyncResult<bool> {
        self.has_device_key("master")
    }

    fn delete_device_key(&self, device_name: &str) -> SyncResult<()> {
        let title = self.item_title(device_name);
        self.delete_item(&title)
    }

    fn delete_master_key(&self) -> SyncResult<()> {
        self.delete_device_key("master")
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct OpItem {
    id: String,
    title: String,
    #[serde(default)]
    fields: Vec<OpField>,
}

impl OpItem {
    fn get_field(&self, label: &str) -> Option<String> {
        self.fields
            .iter()
            .find(|f| f.label.as_deref() == Some(label) || f.id == label)
            .and_then(|f| f.value.clone())
    }
}

#[derive(Debug, Deserialize)]
struct OpField {
    id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpItemSummary {
    id: String,
    title: String,
    #[serde(default)]
    updated_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_item_title_with_prefix() {
        let config = OnePasswordConfig {
            vault: "test".to_string(),
            account: None,
            item_prefix: Some("myproject".to_string()),
        };
        let backend = OnePasswordBackend::new(config);
        assert_eq!(backend.item_title("device1"), "myproject-device1");
    }

    #[test]
    fn test_item_title_default() {
        let config = OnePasswordConfig {
            vault: "test".to_string(),
            account: None,
            item_prefix: None,
        };
        let backend = OnePasswordBackend::new(config);
        assert_eq!(backend.item_title("device1"), "wrota-device1");
    }
}
