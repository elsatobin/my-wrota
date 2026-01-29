mod backend;
pub mod onepassword;

pub use backend::{RemoteKeyInfo, SyncBackend, SyncError, SyncResult};
pub use onepassword::OnePasswordBackend;

use crate::config::{SyncBackendConfig, SyncConfig};
use crate::crypto::Identity;

pub fn create_backend(config: &SyncBackendConfig) -> SyncResult<Box<dyn SyncBackend>> {
    match config {
        SyncBackendConfig::OnePassword(op_config) => {
            Ok(Box::new(OnePasswordBackend::new(op_config.clone())))
        }
    }
}

// auto-push a device key if auto_push is enabled
pub fn auto_push_device(config: &SyncConfig, device_name: &str, identity: &Identity) {
    if !config.auto_push {
        return;
    }

    let backend = match create_backend(&config.backend) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("warning: auto-sync failed to create backend: {}", e);
            return;
        }
    };

    match backend.push_device_key(device_name, identity, false) {
        Ok(()) => println!("  synced to {}", backend.name()),
        Err(SyncError::KeyAlreadyExists(_)) => {
            // key already exists, that's fine
        }
        Err(e) => eprintln!("warning: auto-sync failed: {}", e),
    }
}

// auto-push master key if auto_push is enabled
pub fn auto_push_master(config: &SyncConfig, identity: &Identity) {
    if !config.auto_push {
        return;
    }

    let backend = match create_backend(&config.backend) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("warning: auto-sync failed to create backend: {}", e);
            return;
        }
    };

    match backend.push_master_key(identity, false) {
        Ok(()) => println!("  synced to {}", backend.name()),
        Err(SyncError::KeyAlreadyExists(_)) => {
            // key already exists, that's fine
        }
        Err(e) => eprintln!("warning: auto-sync failed: {}", e),
    }
}
