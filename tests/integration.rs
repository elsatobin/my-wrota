use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn wrota_cmd(work_dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wrota"));
    cmd.current_dir(work_dir);
    // redirect keystore to temp directory for isolation
    cmd.env("WROTA_KEYS_DIR", work_dir.join(".wrota-keys"));
    cmd
}

fn run_wrota(work_dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    let output = wrota_cmd(work_dir).args(args).output().unwrap();
    if !output.status.success() {
        eprintln!("stdout: {}", String::from_utf8_lossy(&output.stdout));
        eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    }
    output
}

fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "command failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn keystore_dir(work_dir: &std::path::Path) -> std::path::PathBuf {
    work_dir.join(".wrota-keys")
}

fn find_project_id(work_dir: &std::path::Path) -> String {
    let config_contents = fs::read_to_string(work_dir.join("wrota.toml")).unwrap();
    for line in config_contents.lines() {
        if line.starts_with("project_id") {
            let parts: Vec<&str> = line.split('"').collect();
            if parts.len() >= 2 {
                return parts[1].to_string();
            }
        }
    }
    panic!("could not find project_id in wrota.toml");
}

fn key_path(work_dir: &std::path::Path, key_name: &str) -> std::path::PathBuf {
    let project_id = find_project_id(work_dir);
    keystore_dir(work_dir)
        .join("keys")
        .join(&project_id)
        .join(format!("{}.key", key_name))
}

#[test]
fn test_init() {
    let temp = TempDir::new().unwrap();
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);

    assert!(temp.path().join("wrota.toml").exists());
    assert!(temp.path().join("secrets").exists());
}

#[test]
fn test_full_workflow() {
    let temp = TempDir::new().unwrap();

    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);
    assert!(key_path(temp.path(), "master").exists());

    let output = run_wrota(temp.path(), &["device", "new", "test-device"]);
    assert_success(&output);
    assert!(key_path(temp.path(), "test-device").exists());

    let output = run_wrota(
        temp.path(),
        &["secret", "set", "wifi_password", "-v", "hunter2"],
    );
    assert_success(&output);
    assert!(temp.path().join("secrets/secrets.toml").exists());

    let output = run_wrota(temp.path(), &["secret", "list"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("wifi_password"));

    let output = run_wrota(temp.path(), &["device", "list"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("test-device"));

    let bundle_path = temp.path().join("test-device.bundle");
    let output = run_wrota(
        temp.path(),
        &["device", "add-secret", "test-device", "wifi_password"],
    );
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["bundle", "test-device", "-o", bundle_path.to_str().unwrap()],
    );
    assert_success(&output);
    assert!(bundle_path.exists());

    let bundle_contents = fs::read_to_string(&bundle_path).unwrap();
    assert!(bundle_contents.contains("wifi_password"));
    assert!(bundle_contents.contains("-----BEGIN AGE ENCRYPTED FILE-----"));

    let output_dir = temp.path().join("decrypted");
    let device_key = key_path(temp.path(), "test-device");
    let output = run_wrota(
        temp.path(),
        &[
            "decrypt",
            bundle_path.to_str().unwrap(),
            device_key.to_str().unwrap(),
            "-o",
            output_dir.to_str().unwrap(),
        ],
    );
    assert_success(&output);

    let decrypted_secret = output_dir.join("wifi_password");
    assert!(decrypted_secret.exists());
    let decrypted_value = fs::read_to_string(&decrypted_secret).unwrap();
    assert_eq!(decrypted_value, "hunter2");
}

#[test]
fn test_secret_groups() {
    let temp = TempDir::new().unwrap();

    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &[
            "secret",
            "group",
            "network",
            "-s",
            "wifi_ssid",
            "-s",
            "wifi_password",
            "--early-boot",
        ],
    );
    assert_success(&output);

    let config_contents = fs::read_to_string(temp.path().join("wrota.toml")).unwrap();
    assert!(config_contents.contains("[secret_groups.network]"));
    assert!(config_contents.contains("early_boot = true"));

    let output = run_wrota(temp.path(), &["device", "new", "iot-sensor"]);
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["device", "add-group", "iot-sensor", "network"],
    );
    assert_success(&output);

    let output = run_wrota(temp.path(), &["device", "show", "iot-sensor"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("network"));
}

#[test]
fn test_multiple_devices() {
    let temp = TempDir::new().unwrap();

    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["device", "new", "device-a"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["device", "new", "device-b"]);
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["secret", "set", "shared_secret", "-v", "shared123"],
    );
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["secret", "set", "device_a_only", "-v", "onlyA"],
    );
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["device", "add-secret", "device-a", "shared_secret"],
    );
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["device", "add-secret", "device-a", "device_a_only"],
    );
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["device", "add-secret", "device-b", "shared_secret"],
    );
    assert_success(&output);

    let bundle_a = temp.path().join("device-a.bundle");
    let bundle_b = temp.path().join("device-b.bundle");

    let output = run_wrota(
        temp.path(),
        &["bundle", "device-a", "-o", bundle_a.to_str().unwrap()],
    );
    assert_success(&output);

    let output = run_wrota(
        temp.path(),
        &["bundle", "device-b", "-o", bundle_b.to_str().unwrap()],
    );
    assert_success(&output);

    let bundle_a_contents = fs::read_to_string(&bundle_a).unwrap();
    let bundle_b_contents = fs::read_to_string(&bundle_b).unwrap();

    assert!(bundle_a_contents.contains("shared_secret"));
    assert!(bundle_a_contents.contains("device_a_only"));
    assert!(bundle_b_contents.contains("shared_secret"));
    assert!(!bundle_b_contents.contains("device_a_only"));

    let output_a = temp.path().join("decrypted-a");
    let key_a = key_path(temp.path(), "device-a");
    let output = run_wrota(
        temp.path(),
        &[
            "decrypt",
            bundle_a.to_str().unwrap(),
            key_a.to_str().unwrap(),
            "-o",
            output_a.to_str().unwrap(),
        ],
    );
    assert_success(&output);

    let decrypted = fs::read_to_string(output_a.join("shared_secret")).unwrap();
    assert_eq!(decrypted, "shared123");

    let decrypted = fs::read_to_string(output_a.join("device_a_only")).unwrap();
    assert_eq!(decrypted, "onlyA");

    let output_b = temp.path().join("decrypted-b");
    let key_b = key_path(temp.path(), "device-b");
    let output = run_wrota(
        temp.path(),
        &[
            "decrypt",
            bundle_b.to_str().unwrap(),
            key_b.to_str().unwrap(),
            "-o",
            output_b.to_str().unwrap(),
        ],
    );
    assert_success(&output);

    let decrypted = fs::read_to_string(output_b.join("shared_secret")).unwrap();
    assert_eq!(decrypted, "shared123");

    assert!(!output_b.join("device_a_only").exists());

    // test that wrong key fails
    let output_wrong = temp.path().join("decrypted-wrong");
    let output = run_wrota(
        temp.path(),
        &[
            "decrypt",
            bundle_a.to_str().unwrap(),
            key_b.to_str().unwrap(),
            "-o",
            output_wrong.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
}

#[test]
fn test_secret_from_stdin() {
    let temp = TempDir::new().unwrap();

    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);

    use std::io::Write;
    let mut child = wrota_cmd(temp.path())
        .args(["secret", "set", "stdin_secret"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"from_stdin_value")
        .unwrap();

    let output = child.wait_with_output().unwrap();
    assert_success(&output);

    let master_key = key_path(temp.path(), "master");
    let output = run_wrota(
        temp.path(),
        &[
            "secret",
            "get",
            "stdin_secret",
            "-i",
            master_key.to_str().unwrap(),
        ],
    );
    assert_success(&output);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "from_stdin_value");
}

#[test]
fn test_keys_command() {
    let temp = TempDir::new().unwrap();

    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["device", "new", "test-device"]);
    assert_success(&output);

    let output = run_wrota(temp.path(), &["keys", "list"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("master:"));
    assert!(stdout.contains("test-device:"));

    let output = run_wrota(temp.path(), &["keys", "path", "test-device"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("test-device.key"));

    let output = run_wrota(temp.path(), &["keys", "export", "test-device"]);
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("AGE-SECRET-KEY-"));
}

// ============================================================================
// key isolation tests - verify private keys never leak into project directory
// ============================================================================

fn contains_private_key(content: &str) -> bool {
    content.contains("AGE-SECRET-KEY-")
}

fn scan_dir_for_private_keys(dir: &std::path::Path, exclude: &std::path::Path) -> Vec<String> {
    let mut leaks = Vec::new();
    
    if !dir.exists() {
        return leaks;
    }
    
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        
        // skip the keystore directory (that's where keys should be)
        if path.starts_with(exclude) {
            continue;
        }
        
        if path.is_file() {
            if let Ok(content) = fs::read_to_string(path) {
                if contains_private_key(&content) {
                    leaks.push(path.display().to_string());
                }
            }
        }
    }
    
    leaks
}

#[test]
fn test_no_private_keys_in_project_after_init() {
    let temp = TempDir::new().unwrap();
    let keystore = keystore_dir(temp.path());
    
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);
    
    // no .keys directory should exist in project
    assert!(
        !temp.path().join("secrets/.keys").exists(),
        "secrets/.keys directory should not exist - keys belong in keystore"
    );
    
    let leaks = scan_dir_for_private_keys(temp.path(), &keystore);
    assert!(
        leaks.is_empty(),
        "private keys leaked into project directory: {:?}",
        leaks
    );
}

#[test]
fn test_no_private_keys_in_project_after_identity_generate() {
    let temp = TempDir::new().unwrap();
    let keystore = keystore_dir(temp.path());
    
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);
    
    // master key should NOT be in secrets/ directory
    assert!(
        !temp.path().join("secrets/master.key").exists(),
        "master.key should not be in project - should be in keystore"
    );
    
    let leaks = scan_dir_for_private_keys(temp.path(), &keystore);
    assert!(
        leaks.is_empty(),
        "private keys leaked into project directory: {:?}",
        leaks
    );
}

#[test]
fn test_no_private_keys_in_project_after_device_new() {
    let temp = TempDir::new().unwrap();
    let keystore = keystore_dir(temp.path());
    
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["device", "new", "sensor-1"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["device", "new", "sensor-2"]);
    assert_success(&output);
    
    // device keys should NOT be in secrets/.keys/
    assert!(
        !temp.path().join("secrets/.keys/sensor-1.key").exists(),
        "device key should not be in project"
    );
    assert!(
        !temp.path().join("secrets/.keys/sensor-2.key").exists(),
        "device key should not be in project"
    );
    
    let leaks = scan_dir_for_private_keys(temp.path(), &keystore);
    assert!(
        leaks.is_empty(),
        "private keys leaked into project directory: {:?}",
        leaks
    );
}

#[test]
fn test_wrota_toml_contains_only_public_keys() {
    let temp = TempDir::new().unwrap();
    
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["device", "new", "sensor-1"]);
    assert_success(&output);
    
    let config_contents = fs::read_to_string(temp.path().join("wrota.toml")).unwrap();
    
    assert!(
        !contains_private_key(&config_contents),
        "wrota.toml contains private key! this would leak secrets when committed to git"
    );
    
    // should contain public keys (age1...)
    assert!(
        config_contents.contains("age1"),
        "wrota.toml should contain public keys (age1...)"
    );
}

#[test]
fn test_secrets_toml_contains_no_private_keys() {
    let temp = TempDir::new().unwrap();
    
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["secret", "set", "api_key", "-v", "secret123"]);
    assert_success(&output);
    
    let secrets_contents = fs::read_to_string(temp.path().join("secrets/secrets.toml")).unwrap();
    
    assert!(
        !contains_private_key(&secrets_contents),
        "secrets.toml contains private key!"
    );
}

#[test]
fn test_bundle_contains_no_private_keys() {
    let temp = TempDir::new().unwrap();
    
    let output = run_wrota(temp.path(), &["init"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["identity", "generate"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["device", "new", "sensor"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["secret", "set", "wifi", "-v", "password123"]);
    assert_success(&output);
    
    let output = run_wrota(temp.path(), &["device", "add-secret", "sensor", "wifi"]);
    assert_success(&output);
    
    let bundle_path = temp.path().join("sensor.bundle");
    let output = run_wrota(
        temp.path(),
        &["bundle", "sensor", "-o", bundle_path.to_str().unwrap()],
    );
    assert_success(&output);
    
    let bundle_contents = fs::read_to_string(&bundle_path).unwrap();
    
    assert!(
        !contains_private_key(&bundle_contents),
        "bundle contains private key! bundles should only contain encrypted data"
    );
}

#[test]
fn test_full_workflow_no_key_leaks() {
    let temp = TempDir::new().unwrap();
    let keystore = keystore_dir(temp.path());
    
    // complete workflow
    assert_success(&run_wrota(temp.path(), &["init"]));
    assert_success(&run_wrota(temp.path(), &["identity", "generate"]));
    assert_success(&run_wrota(temp.path(), &["device", "new", "kitchen"]));
    assert_success(&run_wrota(temp.path(), &["device", "new", "garage"]));
    assert_success(&run_wrota(temp.path(), &["secret", "set", "wifi_ssid", "-v", "MyNetwork"]));
    assert_success(&run_wrota(temp.path(), &["secret", "set", "wifi_pass", "-v", "hunter2"]));
    assert_success(&run_wrota(
        temp.path(),
        &["secret", "group", "network", "-s", "wifi_ssid", "-s", "wifi_pass"],
    ));
    assert_success(&run_wrota(temp.path(), &["device", "add-group", "kitchen", "network"]));
    assert_success(&run_wrota(temp.path(), &["device", "add-group", "garage", "network"]));
    
    let bundle1 = temp.path().join("kitchen.bundle");
    let bundle2 = temp.path().join("garage.bundle");
    assert_success(&run_wrota(
        temp.path(),
        &["bundle", "kitchen", "-o", bundle1.to_str().unwrap()],
    ));
    assert_success(&run_wrota(
        temp.path(),
        &["bundle", "garage", "-o", bundle2.to_str().unwrap()],
    ));
    
    // scan entire project for private keys
    let leaks = scan_dir_for_private_keys(temp.path(), &keystore);
    assert!(
        leaks.is_empty(),
        "private keys leaked into project after full workflow: {:?}\n\
         these files would be committed to git and expose secrets!",
        leaks
    );
    
    // verify keys ARE in keystore (they should exist somewhere)
    assert!(
        key_path(temp.path(), "master").exists(),
        "master key should exist in keystore"
    );
    assert!(
        key_path(temp.path(), "kitchen").exists(),
        "device key should exist in keystore"
    );
    assert!(
        key_path(temp.path(), "garage").exists(),
        "device key should exist in keystore"
    );
}
