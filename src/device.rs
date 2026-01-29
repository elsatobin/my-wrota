use crate::config::Config;
use crate::crypto::{AgeBackend, CryptoBackend, Identity};
use crate::error::Result;
use crate::keystore::KeyStore;

pub struct DeviceManager<'a> {
    config: &'a mut Config,
    keystore: &'a KeyStore,
    crypto: AgeBackend,
}

impl<'a> DeviceManager<'a> {
    pub fn new(config: &'a mut Config, keystore: &'a KeyStore) -> Self {
        Self {
            config,
            keystore,
            crypto: AgeBackend::new(),
        }
    }

    pub fn create_device(&mut self, name: &str) -> Result<Identity> {
        let identity = self.crypto.generate_identity()?;
        let recipient = self.crypto.identity_to_recipient(&identity)?;

        self.config.add_device(name.to_string(), recipient)?;
        self.keystore.store_device_identity(name, &identity)?;

        Ok(identity)
    }

    pub fn add_to_group(&mut self, device_name: &str, group: &str) -> Result<()> {
        let device = self
            .config
            .devices
            .get_mut(device_name)
            .ok_or_else(|| crate::error::WrotaError::DeviceNotFound(device_name.to_string()))?;

        if !device.groups.contains(&group.to_string()) {
            device.groups.push(group.to_string());
        }
        Ok(())
    }

    pub fn add_secret(&mut self, device_name: &str, secret: &str) -> Result<()> {
        let device = self
            .config
            .devices
            .get_mut(device_name)
            .ok_or_else(|| crate::error::WrotaError::DeviceNotFound(device_name.to_string()))?;

        if !device.extra_secrets.contains(&secret.to_string()) {
            device.extra_secrets.push(secret.to_string());
        }
        Ok(())
    }
}
