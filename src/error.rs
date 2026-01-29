use thiserror::Error;

#[derive(Error, Debug)]
pub enum WrotaError {
    #[error("config not found: {0}")]
    ConfigNotFound(String),

    #[error("config already exists at {0}")]
    ConfigAlreadyExists(String),

    #[error("device not found: {0}")]
    DeviceNotFound(String),

    #[error("device already exists: {0}")]
    DeviceAlreadyExists(String),

    #[error("invalid device name: {0}")]
    InvalidDeviceName(String),

    #[error("secret not found: {0}")]
    SecretNotFound(String),

    #[allow(dead_code)]
    #[error("secret already exists: {0}")]
    SecretAlreadyExists(String),

    #[error("no master identity configured")]
    NoMasterIdentity,

    #[error("invalid identity: {0}")]
    InvalidIdentity(String),

    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("toml parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("toml serialize error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
}

pub type Result<T> = std::result::Result<T, WrotaError>;
