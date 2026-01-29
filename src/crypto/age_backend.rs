use std::io::{Read, Write};

use age::{
    Decryptor, Encryptor,
    armor::{ArmoredReader, ArmoredWriter, Format},
    secrecy::ExposeSecret,
    x25519,
};

use super::{CryptoBackend, Identity};
use crate::error::{Result, WrotaError};

pub struct AgeBackend;

impl AgeBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AgeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl CryptoBackend for AgeBackend {
    fn generate_identity(&self) -> Result<Identity> {
        let secret = x25519::Identity::generate();
        let public = secret.to_public();

        Ok(Identity::new_age(
            secret.to_string().expose_secret().to_string(),
            public.to_string(),
        ))
    }

    fn encrypt(&self, plaintext: &[u8], recipients: &[&str]) -> Result<Vec<u8>> {
        let parsed_recipients: Vec<x25519::Recipient> = recipients
            .iter()
            .map(|r| {
                r.parse()
                    .map_err(|e| WrotaError::InvalidIdentity(format!("{}: {}", r, e)))
            })
            .collect::<Result<Vec<_>>>()?;

        let recipients_ref: Vec<&x25519::Recipient> = parsed_recipients.iter().collect();

        let encryptor = Encryptor::with_recipients(recipients_ref.into_iter().map(|r| r as _))
            .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;

        let mut output = Vec::new();
        {
            let armor_writer = ArmoredWriter::wrap_output(&mut output, Format::AsciiArmor)
                .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;

            let mut writer = encryptor
                .wrap_output(armor_writer)
                .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;

            writer
                .write_all(plaintext)
                .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;

            writer
                .finish()
                .and_then(|armor| armor.finish())
                .map_err(|e| WrotaError::EncryptionFailed(e.to_string()))?;
        }

        Ok(output)
    }

    fn decrypt(&self, ciphertext: &[u8], identity: &Identity) -> Result<Vec<u8>> {
        let age_identity: x25519::Identity = identity
            .private_key
            .expose_secret()
            .parse()
            .map_err(|_| WrotaError::InvalidIdentity("failed to parse age identity".to_string()))?;

        let armor_reader = ArmoredReader::new(ciphertext);
        let decryptor = Decryptor::new(armor_reader)
            .map_err(|e| WrotaError::DecryptionFailed(e.to_string()))?;

        if decryptor.is_scrypt() {
            return Err(WrotaError::DecryptionFailed(
                "passphrase-encrypted files not supported".to_string(),
            ));
        }

        let mut reader = decryptor
            .decrypt(std::iter::once(&age_identity as &dyn age::Identity))
            .map_err(|e| WrotaError::DecryptionFailed(e.to_string()))?;

        let mut output = Vec::new();
        reader
            .read_to_end(&mut output)
            .map_err(|e| WrotaError::DecryptionFailed(e.to_string()))?;

        Ok(output)
    }

    fn identity_to_recipient(&self, identity: &Identity) -> Result<String> {
        Ok(identity.public_key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let backend = AgeBackend::new();
        let identity = backend.generate_identity().unwrap();

        let plaintext = b"hello wrota";
        let ciphertext = backend.encrypt(plaintext, &[identity.recipient()]).unwrap();
        let decrypted = backend.decrypt(&ciphertext, &identity).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_multiple_recipients() {
        let backend = AgeBackend::new();
        let id1 = backend.generate_identity().unwrap();
        let id2 = backend.generate_identity().unwrap();

        let plaintext = b"shared secret";
        let ciphertext = backend
            .encrypt(plaintext, &[id1.recipient(), id2.recipient()])
            .unwrap();

        let decrypted1 = backend.decrypt(&ciphertext, &id1).unwrap();
        let decrypted2 = backend.decrypt(&ciphertext, &id2).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted1.as_slice());
        assert_eq!(plaintext.as_slice(), decrypted2.as_slice());
    }
}
