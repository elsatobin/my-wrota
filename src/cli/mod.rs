pub mod bundle;
pub mod decrypt;
pub mod device;
pub mod identity;
pub mod init;
pub mod inject;
pub mod keys;
pub mod secret;
pub mod sync;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "wrota")]
#[command(about = "secrets management for nix deployments")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// initialize a new wrota configuration
    Init {
        /// path to create the config (defaults to current directory)
        #[arg(short, long)]
        path: Option<PathBuf>,
    },

    /// manage master identities
    #[command(subcommand)]
    Identity(IdentityCommand),

    /// manage devices
    #[command(subcommand)]
    Device(DeviceCommand),

    /// manage secrets
    #[command(subcommand)]
    Secret(SecretCommand),

    /// generate a bundle for a device
    Bundle {
        /// device name
        device: String,

        /// output path (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// decrypt secrets from a bundle (runs on device)
    Decrypt {
        /// path to the secrets bundle or directory
        secrets_dir: PathBuf,

        /// path to the device's private key
        key_file: PathBuf,

        /// output directory for decrypted secrets
        #[arg(short, long, default_value = "/run/secrets")]
        output_dir: PathBuf,
    },

    /// manage keys stored outside the project
    #[command(subcommand)]
    Keys(KeysCommand),

    /// inject device key into an image
    Inject {
        /// path to the image file
        image: PathBuf,

        /// device name
        #[arg(short, long)]
        device: String,

        /// destination path for key in image (defaults to /etc/wrota/key)
        #[arg(long)]
        key_path: Option<PathBuf>,
    },

    /// sync keys with external secret manager (1Password, etc.)
    #[command(subcommand)]
    Sync(SyncCommand),
}

#[derive(Subcommand)]
pub enum IdentityCommand {
    /// add a master identity
    Add {
        /// path to an age key file, or recipient string
        identity: String,
    },

    /// generate a new master identity
    Generate {
        /// output path for the private key
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// list master identities
    List,
}

#[derive(Subcommand)]
pub enum DeviceCommand {
    /// create a new device with generated identity
    New {
        /// device name
        name: String,

        /// groups to add the device to (can specify multiple)
        #[arg(short, long, num_args = 1..)]
        groups: Vec<String>,
    },

    /// list all devices
    List,

    /// show device details
    Show {
        /// device name
        name: String,
    },

    /// add device to a secret group
    AddGroup {
        /// device name
        device: String,

        /// group name
        group: String,
    },

    /// add a specific secret to a device
    AddSecret {
        /// device name
        device: String,

        /// secret name
        secret: String,
    },

    /// trust an existing device by extracting its ssh host key
    Trust {
        /// device name
        name: String,

        /// ssh target (user@host)
        #[arg(long)]
        ssh: String,
    },
}

#[derive(Subcommand)]
pub enum SecretCommand {
    /// set a secret value
    Set {
        /// secret name
        name: String,

        /// secret value (reads from stdin if not provided)
        #[arg(short, long)]
        value: Option<String>,

        /// read value from file
        #[arg(short, long)]
        file: Option<PathBuf>,
    },

    /// get a secret value (requires master identity)
    Get {
        /// secret name
        name: String,

        /// path to identity file
        #[arg(short, long)]
        identity: PathBuf,
    },

    /// list all secrets
    List,

    /// remove a secret
    Remove {
        /// secret name
        name: String,
    },

    /// edit a secret in $EDITOR
    Edit {
        /// secret name
        name: String,

        /// path to identity file (uses keystore master key if not provided)
        #[arg(short, long)]
        identity: Option<PathBuf>,
    },

    /// create a new secret in $EDITOR
    New {
        /// secret name
        name: String,
    },

    /// create or update a secret group
    Group {
        /// group name
        name: String,

        /// secrets in the group (can specify multiple)
        #[arg(short, long, num_args = 1..)]
        secrets: Vec<String>,

        /// mark as early-boot (decrypted in initrd)
        #[arg(long)]
        early_boot: bool,
    },
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// list all keys for this project
    List,

    /// show path to a device key
    Path {
        /// device name
        device: String,
    },

    /// export a device key to stdout
    Export {
        /// device name
        device: String,
    },

    /// show the keystore base directory
    Dir,
}

#[derive(Subcommand)]
pub enum SyncCommand {
    /// push keys to external secret manager
    Push {
        /// device name (pushes all if not specified)
        #[arg(short, long)]
        device: Option<String>,

        /// include master key
        #[arg(long)]
        master: bool,

        /// overwrite existing keys in remote
        #[arg(short, long)]
        force: bool,
    },

    /// pull keys from external secret manager
    Pull {
        /// device name (pulls all if not specified)
        #[arg(short, long)]
        device: Option<String>,

        /// include master key
        #[arg(long)]
        master: bool,

        /// overwrite existing local keys
        #[arg(short, long)]
        force: bool,
    },

    /// show sync status (compare local vs remote)
    Status,

    /// list keys in remote secret manager
    List,

    /// delete a key from remote secret manager
    Delete {
        /// device name
        device: String,
    },

    /// delete master key from remote secret manager
    DeleteMaster,
}
