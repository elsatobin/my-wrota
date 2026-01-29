use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value")]
pub enum IdentityKind {
    #[serde(rename = "age")]
    Age,
    #[serde(rename = "ssh")]
    Ssh,
}

// wraps SecretString for Clone + serde, zeroed on drop
#[derive(Debug)]
pub struct PrivateKey(SecretString);

impl PrivateKey {
    pub fn new(mut key: String) -> Self {
        let secret = SecretString::from(key.clone());
        key.zeroize();
        Self(secret)
    }

    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        Self(SecretString::from(self.0.expose_secret().to_owned()))
    }
}

impl Serialize for PrivateKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.expose_secret().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PrivateKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = Zeroizing::new(String::deserialize(deserializer)?);
        Ok(Self(SecretString::from((*s).clone())))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub kind: IdentityKind,
    pub private_key: PrivateKey,
    pub public_key: String,
}

impl Identity {
    pub fn new_age(private_key: String, public_key: String) -> Self {
        Self {
            kind: IdentityKind::Age,
            private_key: PrivateKey::new(private_key),
            public_key,
        }
    }

    #[allow(dead_code)]
    pub fn recipient(&self) -> &str {
        &self.public_key
    }
}
