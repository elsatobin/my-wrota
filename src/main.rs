mod cli;
mod config;
mod crypto;
mod device;
mod editor;
mod error;
mod keystore;
mod secret;
pub mod sync;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Command};

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Init { path } => cli::init::run(path),
        Command::Identity(cmd) => cli::identity::run(cmd),
        Command::Device(cmd) => cli::device::run(cmd),
        Command::Secret(cmd) => cli::secret::run(cmd),
        Command::Bundle { device, output } => cli::bundle::run(device, output),
        Command::Decrypt {
            secrets_dir,
            key_file,
            output_dir,
        } => cli::decrypt::run(secrets_dir, key_file, output_dir),
        Command::Keys(cmd) => cli::keys::run(cmd),
        Command::Inject {
            image,
            device,
            key_path,
        } => cli::inject::run(image, device, key_path),
        Command::Sync(cmd) => cli::sync::run(cmd),
    }
}
