use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

// returns $VISUAL, $EDITOR, or vi
pub fn get_editor() -> String {
    std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string())
}

pub fn open_in_editor(path: &Path) -> Result<()> {
    let editor = get_editor();

    let status = Command::new(&editor)
        .arg(path)
        .status()
        .with_context(|| format!("failed to run editor: {}", editor))?;

    if !status.success() {
        anyhow::bail!("editor exited with non-zero status");
    }

    Ok(())
}

// temp file with 0600 permissions, auto-deleted on drop
pub struct SecureTempFile {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl SecureTempFile {
    pub fn new(name: &str, content: &[u8]) -> Result<Self> {
        let dir = tempfile::tempdir().context("failed to create temp directory")?;
        let path = dir.path().join(name);

        fs::write(&path, content).context("failed to write to temp file")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&path, perms)?;
        }

        Ok(Self { _dir: dir, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read(&self) -> Result<Vec<u8>> {
        fs::read(&self.path).context("failed to read temp file")
    }
}
