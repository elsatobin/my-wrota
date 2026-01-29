use std::fmt;

use crate::crypto::Identity;

pub type SyncResult<T> = Result<T, SyncError>;

#[derive(Debug)]
pub enum SyncError {
    NotConfigured,
    CliNotFound(String),
    AuthFailed(String),
    KeyNotFound(String),
    KeyAlreadyExists(String),
    BackendError(String),
    SerializationError(String),
    PermissionDenied(String),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::NotConfigured => write!(f, "sync backend not configured"),
            SyncError::CliNotFound(cmd) => write!(f, "CLI tool not found: {}", cmd),
            SyncError::AuthFailed(msg) => write!(f, "authentication failed: {}", msg),
            SyncError::KeyNotFound(name) => write!(f, "key not found in remote: {}", name),
            SyncError::KeyAlreadyExists(name) => {
                write!(f, "key already exists in remote: {}", name)
            }
            SyncError::BackendError(msg) => write!(f, "backend error: {}", msg),
            SyncError::SerializationError(msg) => write!(f, "serialization error: {}", msg),
            SyncError::PermissionDenied(msg) => write!(f, "permission denied: {}", msg),
        }
    }
}

impl std::error::Error for SyncError {}

#[derive(Debug, Clone)]
pub struct RemoteKeyInfo {
    pub name: String,
    pub modified: Option<String>,
    pub remote_id: Option<String>,
}

pub trait SyncBackend: Send + Sync {
    fn name(&self) -> &str;
    fn check_connection(&self) -> SyncResult<()>;
    fn push_device_key(
        &self,
        device_name: &str,
        identity: &Identity,
        overwrite: bool,
    ) -> SyncResult<()>;
    fn push_master_key(&self, identity: &Identity, overwrite: bool) -> SyncResult<()>;
    fn pull_device_key(&self, device_name: &str) -> SyncResult<Identity>;
    fn pull_master_key(&self) -> SyncResult<Identity>;
    fn list_keys(&self) -> SyncResult<Vec<RemoteKeyInfo>>;
    fn has_device_key(&self, device_name: &str) -> SyncResult<bool>;
    fn has_master_key(&self) -> SyncResult<bool>;
    fn delete_device_key(&self, device_name: &str) -> SyncResult<()>;
    fn delete_master_key(&self) -> SyncResult<()>;
}
