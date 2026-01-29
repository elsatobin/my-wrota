use std::fs;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{bail, Context, Result};
use tempfile::TempDir;

use crate::config::Config;
use crate::keystore::KeyStore;

const DEFAULT_KEY_PATH: &str = "/etc/wrota/key";

pub fn run(image: PathBuf, device: String, key_path: Option<PathBuf>) -> Result<()> {
    let config = Config::load_or_find(None)?;
    let keystore = KeyStore::new(&config.project_id)?;

    if !keystore.has_device_key(&device) {
        bail!("no key found for device '{}' - generate one first", device);
    }

    let identity = keystore.load_device_identity(&device)?;
    let dest_path = key_path.unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_PATH));

    inject_key(&image, identity.private_key.expose_secret(), &dest_path)?;

    println!("injected key for '{}' into {}", device, image.display());
    println!("key path in image: {}", dest_path.display());

    Ok(())
}

fn inject_key(image: &std::path::Path, key_content: &str, dest_path: &std::path::Path) -> Result<()> {
    let mount_dir = TempDir::new().context("failed to create temp mount dir")?;

    let loop_device = setup_loop_device(image)?;

    let result = (|| -> Result<()> {
        mount_image(&loop_device, mount_dir.path())?;

        let full_dest = mount_dir.path().join(dest_path.strip_prefix("/").unwrap_or(dest_path));

        if let Some(parent) = full_dest.parent() {
            fs::create_dir_all::<&std::path::Path>(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }

        fs::write(&full_dest, key_content)
            .with_context(|| format!("failed to write key to {}", full_dest.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&full_dest)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&full_dest, perms)?;
        }

        Ok(())
    })();

    unmount_image(mount_dir.path()).ok();
    cleanup_loop_device(&loop_device).ok();

    result
}

fn setup_loop_device(image: &std::path::Path) -> Result<String> {
    let output = Command::new("losetup")
        .args(["--find", "--show", "--partscan"])
        .arg(image)
        .output()
        .context("failed to run losetup")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("losetup failed: {}", stderr);
    }

    let loop_device = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(loop_device)
}

fn mount_image(loop_device: &str, mount_point: &std::path::Path) -> Result<()> {
    let partitions = find_partitions(loop_device)?;

    let partition = if partitions.is_empty() {
        loop_device.to_string()
    } else {
        partitions.into_iter().find(|p| {
            p.ends_with("p1") || p.ends_with("p2")
        }).unwrap_or_else(|| format!("{}p1", loop_device))
    };

    let status = Command::new("mount")
        .arg(&partition)
        .arg(mount_point)
        .status()
        .context("failed to run mount")?;

    if !status.success() {
        bail!("mount failed for partition {}", partition);
    }

    Ok(())
}

fn find_partitions(loop_device: &str) -> Result<Vec<String>> {
    let mut partitions = Vec::new();

    if let Ok(entries) = fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let loop_name = loop_device.trim_start_matches("/dev/");
            if name.starts_with(loop_name) && name != loop_name {
                partitions.push(format!("/dev/{}", name));
            }
        }
    }

    partitions.sort();
    Ok(partitions)
}

fn unmount_image(mount_point: &std::path::Path) -> Result<()> {
    let status = Command::new("umount")
        .arg(mount_point)
        .status()
        .context("failed to run umount")?;

    if !status.success() {
        bail!("umount failed");
    }

    Ok(())
}

fn cleanup_loop_device(loop_device: &str) -> Result<()> {
    let status = Command::new("losetup")
        .args(["-d", loop_device])
        .status()
        .context("failed to run losetup -d")?;

    if !status.success() {
        bail!("losetup -d failed");
    }

    Ok(())
}
