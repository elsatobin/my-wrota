{
  pkgs,
  wrota,
}: let
  makeTestSecrets =
    pkgs.runCommand "wrota-test-secrets" {
      nativeBuildInputs = [wrota pkgs.coreutils];
    } ''
      mkdir -p $out
      cd $out

      export WROTA_KEYS_DIR=$out/.wrota-keys

      ${wrota}/bin/wrota init
      ${wrota}/bin/wrota identity generate
      ${wrota}/bin/wrota device new test-device
      ${wrota}/bin/wrota secret set test_secret --value "hello-from-wrota"
      ${wrota}/bin/wrota secret set early_secret --value "early-boot-secret"
      ${wrota}/bin/wrota secret group early --secrets early_secret --early-boot
      ${wrota}/bin/wrota secret group normal --secrets test_secret
      ${wrota}/bin/wrota device add-group test-device early
      ${wrota}/bin/wrota device add-group test-device normal
      ${wrota}/bin/wrota bundle test-device --output test-device.bundle

      PROJECT_ID=$(grep 'project_id' wrota.toml | sed 's/.*"\(.*\)".*/\1/')
      mkdir -p $out/device-key
      cp $out/.wrota-keys/keys/$PROJECT_ID/test-device.key $out/device-key/key
    '';

  # simulates git-committable output to verify no private key leakage
  makeCommittableSecrets =
    pkgs.runCommand "wrota-committable-secrets" {
      nativeBuildInputs = [wrota pkgs.coreutils pkgs.findutils pkgs.gnugrep];
    } ''
      mkdir -p $out
      cd $out

      export WROTA_KEYS_DIR=$(mktemp -d)

      ${wrota}/bin/wrota init
      ${wrota}/bin/wrota identity generate
      ${wrota}/bin/wrota device new sensor-1
      ${wrota}/bin/wrota device new sensor-2
      ${wrota}/bin/wrota secret set wifi_password --value "supersecret"
      ${wrota}/bin/wrota secret set api_key --value "key123"
      ${wrota}/bin/wrota device add-secret sensor-1 wifi_password
      ${wrota}/bin/wrota device add-secret sensor-2 wifi_password
      ${wrota}/bin/wrota bundle sensor-1 --output sensor-1.bundle
      ${wrota}/bin/wrota bundle sensor-2 --output sensor-2.bundle

      if grep -r "AGE-SECRET-KEY-" . --include="*.toml" --include="*.bundle" 2>/dev/null; then
        echo "ERROR: private key found in committable files!"
        exit 1
      fi

      if grep "AGE-SECRET-KEY-" wrota.toml 2>/dev/null; then
        echo "ERROR: private key in wrota.toml!"
        exit 1
      fi

      if grep "AGE-SECRET-KEY-" secrets/secrets.toml 2>/dev/null; then
        echo "ERROR: private key in secrets.toml!"
        exit 1
      fi

      for bundle in *.bundle; do
        if grep "AGE-SECRET-KEY-" "$bundle" 2>/dev/null; then
          echo "ERROR: private key in bundle $bundle!"
          exit 1
        fi
      done

      if [ -d "secrets/.keys" ]; then
        echo "ERROR: secrets/.keys directory exists - keys should be external!"
        exit 1
      fi

      echo "all checks passed"
    '';
in {
  basic = pkgs.testers.nixosTest {
    name = "wrota-basic";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      imports = [../../nix/modules/wrota.nix];

      wrota = {
        enable = true;
        package = wrota;
        device = "test-device";
        bundlePath = "${makeTestSecrets}/test-device.bundle";
        identityPath = "${makeTestSecrets}/device-key/key";
        secrets = {
          test_secret = {};
          early_secret = {earlyBoot = true;};
        };
      };

      systemd.services.secret-reader = {
        description = "read wrota secret";
        after = ["wrota.service"];
        wants = ["wrota.service"];
        wantedBy = ["multi-user.target"];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.bash}/bin/bash -c 'cat /run/secrets/test_secret > /tmp/secret-value'";
        };
      };
    };

    testScript = ''
      machine.start()
      machine.wait_for_unit("multi-user.target")

      machine.succeed("systemctl is-active wrota.service")
      machine.succeed("test -f /run/secrets/test_secret")
      machine.succeed("test -f /run/secrets/early_secret")
      machine.succeed("stat -c '%a %U %G' /run/secrets/test_secret | grep '400 root root'")
      machine.succeed("grep -q 'hello-from-wrota' /run/secrets/test_secret")
      machine.succeed("grep -q 'early-boot-secret' /run/secrets/early_secret")
      machine.succeed("test -f /tmp/secret-value")
      machine.succeed("grep -q 'hello-from-wrota' /tmp/secret-value")
    '';
  };

  permissions = pkgs.testers.nixosTest {
    name = "wrota-permissions";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      imports = [../../nix/modules/wrota.nix];

      users.users.testuser = {
        isNormalUser = true;
        uid = 1000;
      };
      users.groups.testgroup = {
        gid = 1000;
      };

      wrota = {
        enable = true;
        package = wrota;
        device = "test-device";
        bundlePath = "${makeTestSecrets}/test-device.bundle";
        identityPath = "${makeTestSecrets}/device-key/key";
        secrets = {
          test_secret = {
            owner = "testuser";
            group = "testgroup";
            mode = "0440";
          };
        };
      };
    };

    testScript = ''
      machine.start()
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("wrota.service")

      machine.succeed("stat -c '%U %G' /run/secrets/test_secret | grep 'testuser testgroup'")
      machine.succeed("stat -c '%a' /run/secrets/test_secret | grep '440'")
      machine.succeed("su testuser -c 'cat /run/secrets/test_secret'")
    '';
  };

  wrongKey = pkgs.testers.nixosTest {
    name = "wrota-wrong-key";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      imports = [../../nix/modules/wrota.nix];

      wrota = {
        enable = true;
        package = wrota;
        device = "test-device";
        bundlePath = "${makeTestSecrets}/test-device.bundle";
        identityPath = pkgs.writeText "wrong-key" ''
          AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ
        '';
        secrets = {
          test_secret = {};
        };
      };
    };

    testScript = ''
      machine.start()
      machine.wait_for_unit("multi-user.target")

      machine.fail("systemctl is-active wrota.service")
      machine.fail("test -f /run/secrets/test_secret")
    '';
  };

  # verify that committable files contain no private keys
  noKeyLeaks = pkgs.testers.nixosTest {
    name = "wrota-no-key-leaks";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      environment.systemPackages = [pkgs.gnugrep pkgs.findutils];
    };

    testScript = ''
      machine.start()
      machine.wait_for_unit("multi-user.target")

      machine.succeed("test -d ${makeCommittableSecrets}")

      machine.fail("grep -r 'AGE-SECRET-KEY-' ${makeCommittableSecrets}/wrota.toml")
      machine.fail("grep -r 'AGE-SECRET-KEY-' ${makeCommittableSecrets}/secrets/secrets.toml")
      machine.fail("grep -r 'AGE-SECRET-KEY-' ${makeCommittableSecrets}/sensor-1.bundle")
      machine.fail("grep -r 'AGE-SECRET-KEY-' ${makeCommittableSecrets}/sensor-2.bundle")
      machine.fail("test -d ${makeCommittableSecrets}/secrets/.keys")
      machine.succeed("grep -q 'age1' ${makeCommittableSecrets}/wrota.toml")
    '';
  };

  noSecretsOnDisk = pkgs.testers.nixosTest {
    name = "wrota-no-secrets-on-disk";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      imports = [../../nix/modules/wrota.nix];

      wrota = {
        enable = true;
        package = wrota;
        device = "test-device";
        bundlePath = "${makeTestSecrets}/test-device.bundle";
        identityPath = "${makeTestSecrets}/device-key/key";
        secrets = {
          test_secret = {};
        };
      };

      environment.systemPackages = [pkgs.gnugrep pkgs.findutils];
    };

    testScript = ''
      machine.start()
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("wrota.service")

      machine.succeed("test -f /run/secrets/test_secret")
      machine.succeed("grep -q 'hello-from-wrota' /run/secrets/test_secret")
      machine.succeed("findmnt -n -o FSTYPE /run | grep -q tmpfs")

      # plaintext should not appear on persistent storage
      machine.fail("grep -r 'hello-from-wrota' /etc 2>/dev/null || true | grep -v '/nix/store'")
      machine.fail("grep -r 'hello-from-wrota' /var 2>/dev/null || true | grep -v '/nix/store'")

      machine.succeed("test -f ${makeTestSecrets}/device-key/key")
    '';
  };

  bundleIsolation = pkgs.testers.nixosTest {
    name = "wrota-bundle-isolation";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      environment.systemPackages = [wrota];
    };

    testScript = let
      twoDeviceSecrets =
        pkgs.runCommand "wrota-two-devices" {
          nativeBuildInputs = [wrota pkgs.coreutils];
        } ''
          mkdir -p $out
          cd $out
          export WROTA_KEYS_DIR=$out/.wrota-keys

          ${wrota}/bin/wrota init
          ${wrota}/bin/wrota identity generate
          ${wrota}/bin/wrota device new device-a
          ${wrota}/bin/wrota device new device-b
          ${wrota}/bin/wrota secret set secret_a --value "only-for-device-a"
          ${wrota}/bin/wrota secret set secret_b --value "only-for-device-b"
          ${wrota}/bin/wrota device add-secret device-a secret_a
          ${wrota}/bin/wrota device add-secret device-b secret_b
          ${wrota}/bin/wrota bundle device-a --output device-a.bundle
          ${wrota}/bin/wrota bundle device-b --output device-b.bundle

          PROJECT_ID=$(grep 'project_id' wrota.toml | sed 's/.*"\(.*\)".*/\1/')
          mkdir -p $out/keys
          cp $out/.wrota-keys/keys/$PROJECT_ID/device-a.key $out/keys/
          cp $out/.wrota-keys/keys/$PROJECT_ID/device-b.key $out/keys/
        '';
    in ''
      machine.start()
      machine.wait_for_unit("multi-user.target")

      machine.succeed(
        "${wrota}/bin/wrota decrypt ${twoDeviceSecrets}/device-a.bundle ${twoDeviceSecrets}/keys/device-a.key -o /tmp/a-own"
      )
      machine.succeed("grep -q 'only-for-device-a' /tmp/a-own/secret_a")

      machine.succeed(
        "${wrota}/bin/wrota decrypt ${twoDeviceSecrets}/device-b.bundle ${twoDeviceSecrets}/keys/device-b.key -o /tmp/b-own"
      )
      machine.succeed("grep -q 'only-for-device-b' /tmp/b-own/secret_b")

      # cross-device decryption must fail
      machine.fail(
        "${wrota}/bin/wrota decrypt ${twoDeviceSecrets}/device-b.bundle ${twoDeviceSecrets}/keys/device-a.key -o /tmp/a-cross"
      )
      machine.fail(
        "${wrota}/bin/wrota decrypt ${twoDeviceSecrets}/device-a.bundle ${twoDeviceSecrets}/keys/device-b.key -o /tmp/b-cross"
      )
    '';
  };

  inject = pkgs.testers.nixosTest {
    name = "wrota-inject";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      environment.systemPackages = [wrota pkgs.gnugrep];
      boot.kernelModules = ["loop"];
    };

    testScript = let
      injectTestData =
        pkgs.runCommand "wrota-inject-test-data" {
          nativeBuildInputs = [wrota pkgs.coreutils pkgs.e2fsprogs];
        } ''
          mkdir -p $out
          export WROTA_KEYS_DIR=$out/.wrota-keys

          cd $out
          ${wrota}/bin/wrota init
          ${wrota}/bin/wrota identity generate
          ${wrota}/bin/wrota device new inject-device
          ${wrota}/bin/wrota secret set test_secret --value "injected-secret-value"
          ${wrota}/bin/wrota device add-secret inject-device test_secret
          ${wrota}/bin/wrota bundle inject-device --output inject-device.bundle

          dd if=/dev/zero of=$out/test.img bs=1M count=32
          mkfs.ext4 -F $out/test.img
        '';
    in ''
      machine.start()
      machine.wait_for_unit("multi-user.target")

      machine.succeed("cp ${injectTestData}/test.img /tmp/test.img")
      machine.succeed("cp ${injectTestData}/wrota.toml /tmp/")
      machine.succeed("mkdir -p /tmp/secrets")

      machine.succeed(
        "cd /tmp && "
        "WROTA_KEYS_DIR=${injectTestData}/.wrota-keys "
        "${wrota}/bin/wrota inject /tmp/test.img --device inject-device"
      )

      machine.succeed("mkdir -p /mnt/test")
      machine.succeed("mount -o loop /tmp/test.img /mnt/test")

      machine.succeed("test -f /mnt/test/etc/wrota/key")
      machine.succeed("grep -q 'AGE-SECRET-KEY-' /mnt/test/etc/wrota/key")
      machine.succeed("stat -c '%a' /mnt/test/etc/wrota/key | grep -q '600'")

      machine.succeed("umount /mnt/test")
    '';
  };

  injectWorkflow = pkgs.testers.nixosTest {
    name = "wrota-inject-workflow";

    nodes.machine = {
      config,
      pkgs,
      ...
    }: {
      environment.systemPackages = [wrota pkgs.gnugrep];
      boot.kernelModules = ["loop"];
    };

    testScript = let
      workflowData =
        pkgs.runCommand "wrota-workflow-data" {
          nativeBuildInputs = [wrota pkgs.coreutils pkgs.e2fsprogs];
        } ''
          mkdir -p $out
          export WROTA_KEYS_DIR=$out/.wrota-keys

          cd $out
          ${wrota}/bin/wrota init
          ${wrota}/bin/wrota identity generate
          ${wrota}/bin/wrota device new workflow-device
          ${wrota}/bin/wrota secret set workflow_secret --value "workflow-test-value"
          ${wrota}/bin/wrota device add-secret workflow-device workflow_secret
          ${wrota}/bin/wrota bundle workflow-device --output workflow-device.bundle

          dd if=/dev/zero of=$out/device.img bs=1M count=32
          mkfs.ext4 -F $out/device.img
        '';
    in ''
      machine.start()
      machine.wait_for_unit("multi-user.target")

      machine.succeed("cp ${workflowData}/device.img /tmp/device.img")
      machine.succeed("cp ${workflowData}/wrota.toml /tmp/")
      machine.succeed("mkdir -p /tmp/secrets")

      machine.succeed(
        "cd /tmp && "
        "WROTA_KEYS_DIR=${workflowData}/.wrota-keys "
        "${wrota}/bin/wrota inject /tmp/device.img --device workflow-device"
      )

      machine.succeed("mkdir -p /mnt/device")
      machine.succeed("mount -o loop /tmp/device.img /mnt/device")
      machine.succeed("cp /mnt/device/etc/wrota/key /tmp/extracted-key")
      machine.succeed("umount /mnt/device")

      machine.succeed(
        "${wrota}/bin/wrota decrypt "
        "${workflowData}/workflow-device.bundle "
        "/tmp/extracted-key "
        "-o /tmp/decrypted"
      )

      machine.succeed("test -f /tmp/decrypted/workflow_secret")
      machine.succeed("grep -q 'workflow-test-value' /tmp/decrypted/workflow_secret")
    '';
  };

  # builds a real NixOS disk image, injects key, verifies decryption
  bootInjectedImage = let
    bootTestSecrets =
      pkgs.runCommand "wrota-boot-test-secrets" {
        nativeBuildInputs = [wrota pkgs.coreutils];
      } ''
        mkdir -p $out
        export WROTA_KEYS_DIR=$out/.wrota-keys

        cd $out
        ${wrota}/bin/wrota init
        ${wrota}/bin/wrota identity generate
        ${wrota}/bin/wrota device new boot-device
        ${wrota}/bin/wrota secret set boot_secret --value "secret-from-booted-image"
        ${wrota}/bin/wrota device add-secret boot-device boot_secret
        ${wrota}/bin/wrota bundle boot-device --output boot-device.bundle
      '';

    bootableImage = import (pkgs.path + "/nixos/lib/make-disk-image.nix") {
      inherit pkgs;
      lib = pkgs.lib;
      config =
        (pkgs.nixos {
          imports = [
            ../../nix/modules/wrota.nix
            (pkgs.path + "/nixos/modules/profiles/qemu-guest.nix")
          ];

          boot.loader.grub.device = "/dev/vda";
          fileSystems."/" = {
            device = "/dev/vda1";
            fsType = "ext4";
          };

          wrota = {
            enable = true;
            package = wrota;
            device = "boot-device";
            bundlePath = "${bootTestSecrets}/boot-device.bundle";
            identityPath = "/etc/wrota/key";
            secrets.boot_secret = {};
          };

          environment.etc."wrota-test-marker".text = "booted-injected-image";

          services.getty.autologinUser = "root";
          users.users.root.initialPassword = "test";
        }).config;
      format = "raw";
      partitionTableType = "legacy";
    };
  in
    pkgs.testers.nixosTest {
      name = "wrota-boot-injected-image";

      nodes.machine = {
        config,
        pkgs,
        lib,
        ...
      }: {
        imports = [../../nix/modules/wrota.nix];

        environment.systemPackages = [wrota pkgs.gnugrep];
        boot.kernelModules = ["loop"];
        virtualisation.memorySize = 2048;
        virtualisation.diskSize = 8192;

        wrota = {
          enable = true;
          package = wrota;
          device = "boot-device";
          bundlePath = "${bootTestSecrets}/boot-device.bundle";
          identityPath = "/mnt/injected/etc/wrota/key";
          secrets.boot_secret = {};
        };

        systemd.services.wrota.after = ["mnt-injected.mount"];
        systemd.services.wrota.requires = ["mnt-injected.mount"];
      };

      testScript = ''
        machine.start()
        machine.wait_for_unit("multi-user.target")

        machine.succeed("cp ${bootableImage}/nixos.img /tmp/injected.img")
        machine.succeed("chmod 666 /tmp/injected.img")
        machine.succeed("cp ${bootTestSecrets}/wrota.toml /tmp/")

        machine.succeed(
          "cd /tmp && "
          "WROTA_KEYS_DIR=${bootTestSecrets}/.wrota-keys "
          "${wrota}/bin/wrota inject /tmp/injected.img --device boot-device"
        )

        machine.succeed("mkdir -p /mnt/verify")
        machine.succeed("mount -o loop,offset=1048576 /tmp/injected.img /mnt/verify")
        machine.succeed("test -f /mnt/verify/etc/wrota/key")
        machine.succeed("grep -q 'AGE-SECRET-KEY-' /mnt/verify/etc/wrota/key")
        machine.succeed("umount /mnt/verify")

        machine.succeed("mkdir -p /mnt/injected")
        machine.succeed("mount -o loop,offset=1048576,ro /tmp/injected.img /mnt/injected")

        machine.succeed("systemctl restart wrota.service")
        machine.succeed("systemctl is-active wrota.service")

        machine.succeed("test -f /run/secrets/boot_secret")
        machine.succeed("grep -q 'secret-from-booted-image' /run/secrets/boot_secret")

        machine.succeed("umount /mnt/injected")
      '';
    };
}
