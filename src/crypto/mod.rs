mod age_backend;
pub mod identity;

pub use age_backend::AgeBackend;
pub use identity::{Identity, IdentityKind};

use crate::error::Result;

pub trait CryptoBackend {
    fn generate_identity(&self) -> Result<Identity>;

    fn encrypt(&self, plaintext: &[u8], recipients: &[&str]) -> Result<Vec<u8>>;

    fn decrypt(&self, ciphertext: &[u8], identity: &Identity) -> Result<Vec<u8>>;

    fn identity_to_recipient(&self, identity: &Identity) -> Result<String>;
}
