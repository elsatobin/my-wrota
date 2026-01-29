use anyhow::{Result, bail};

use crate::cli::DeviceCommand;
use crate::config::Config;
use crate::device::DeviceManager;
use crate::keystore::KeyStore;

pub fn run(cmd: DeviceCommand) -> Result<()> {
    match cmd {
        DeviceCommand::New { name, groups } => new_device(name, groups),
        DeviceCommand::List => list_devices(),
        DeviceCommand::Show { name } => show_device(name),
        DeviceCommand::AddGroup { device, group } => add_group(device, group),
        DeviceCommand::AddSecret { device, secret } => add_secret(device, secret),
        DeviceCommand::Trust { name, ssh } => trust_device(name, ssh),
    }
}

fn new_device(name: String, groups: Vec<String>) -> Result<()> {
    let mut config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;
    let mut manager = DeviceManager::new(&mut config, &keystore);

    let identity = manager.create_device(&name)?;

    for group in &groups {
        manager.add_to_group(&name, group)?;
    }

    config.save()?;

    println!("created device: {}", name);
    println!("  recipient: {}", identity.public_key);
    println!("  key: {}", keystore.device_key_path(&name).display());

    if let Some(sync_config) = &config.sync {
        crate::sync::auto_push_device(sync_config, &name, &identity);
    }

    if !groups.is_empty() {
        println!("  groups: {}", groups.join(", "));
    }

    Ok(())
}

fn list_devices() -> Result<()> {
    let config = Config::load_or_find(None)?;

    if config.devices.is_empty() {
        println!("no devices configured");
        println!("run: wrota device new <name>");
        return Ok(());
    }

    println!("devices:");
    for (name, device) in &config.devices {
        println!("  {}", name);
        println!("    recipient: {}", device.recipient);
        if !device.groups.is_empty() {
            println!("    groups: {}", device.groups.join(", "));
        }
    }

    Ok(())
}

fn show_device(name: String) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let device = config.get_device(&name)?;

    println!("device: {}", name);
    println!("  recipient: {}", device.recipient);

    if !device.groups.is_empty() {
        println!("  groups: {}", device.groups.join(", "));
    }

    if !device.extra_secrets.is_empty() {
        println!("  extra secrets: {}", device.extra_secrets.join(", "));
    }

    let secrets = config.device_secrets(&name)?;
    if !secrets.is_empty() {
        println!("  all secrets: {}", secrets.join(", "));
    }

    Ok(())
}

fn add_group(device: String, group: String) -> Result<()> {
    let mut config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;
    let mut manager = DeviceManager::new(&mut config, &keystore);

    manager.add_to_group(&device, &group)?;
    config.save()?;

    println!("added device {} to group {}", device, group);
    Ok(())
}

fn add_secret(device: String, secret: String) -> Result<()> {
    let mut config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;
    let mut manager = DeviceManager::new(&mut config, &keystore);

    manager.add_secret(&device, &secret)?;
    config.save()?;

    println!("added secret {} to device {}", secret, device);
    Ok(())
}

fn trust_device(_name: String, ssh_target: String) -> Result<()> {
    bail!(
        "trust via ssh not yet implemented\n\
        workaround: manually extract the ssh host key and convert to age recipient\n\
        ssh-keyscan {} | ssh-to-age",
        ssh_target
    );
}
