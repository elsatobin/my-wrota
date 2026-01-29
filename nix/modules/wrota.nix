{
  config,
  lib,
  ...
}: let
  cfg = config.wrota;

  secretType = lib.types.submodule ({name, ...}: {
    options = {
      path = lib.mkOption {
        type = lib.types.str;
        default = "/run/secrets/${name}";
      };

      mode = lib.mkOption {
        type = lib.types.str;
        default = "0400";
      };

      owner = lib.mkOption {
        type = lib.types.str;
        default = "root";
      };

      group = lib.mkOption {
        type = lib.types.str;
        default = "root";
      };

      earlyBoot = lib.mkOption {
        type = lib.types.bool;
        default = false;
      };
    };
  });
in {
  options.wrota = {
    enable = lib.mkEnableOption "wrota secrets management";

    package = lib.mkOption {
      type = lib.types.package;
    };

    device = lib.mkOption {
      type = lib.types.str;
    };

    bundlePath = lib.mkOption {
      type = lib.types.path;
    };

    identityPath = lib.mkOption {
      type = lib.types.path;
      default = "/etc/wrota/key";
      description = "path to device private key (injected by wrota inject)";
    };

    secretsDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/secrets";
    };

    secrets = lib.mkOption {
      type = lib.types.attrsOf secretType;
      default = {};
    };
  };

  config = lib.mkIf cfg.enable (
    let
      hasEarlyBoot = lib.any (s: s.earlyBoot) (lib.attrValues cfg.secrets);
    in {
      assertions = [
        {
          assertion = cfg.bundlePath != null;
          message = "wrota.bundlePath must be set";
        }
        {
          assertion = cfg.identityPath != null;
          message = "wrota.identityPath must be set";
        }
      ];

      boot.initrd = lib.mkIf hasEarlyBoot {
        secrets = {
          "/etc/wrota/key" = cfg.identityPath;
          "/etc/wrota/bundle.toml" = cfg.bundlePath;
        };

        systemd.services.wrota-early = {
          wantedBy = ["initrd.target"];
          before = ["initrd-fs.target"];
          unitConfig.DefaultDependencies = false;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${cfg.package}/bin/wrota decrypt /etc/wrota/bundle.toml /etc/wrota/key -o ${cfg.secretsDir}";
          };
        };
      };

      systemd.services.wrota = {
        wantedBy = ["multi-user.target"];
        before = ["network.target"];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${cfg.package}/bin/wrota decrypt ${cfg.bundlePath} ${cfg.identityPath} -o ${cfg.secretsDir}";
        };

        # permissions must be set after decryption completes
        postStart = lib.mkIf (cfg.secrets != {}) ''
          ${lib.concatMapStringsSep "\n" (
            name: let
              secret = cfg.secrets.${name};
            in ''
              if [ -f "${secret.path}" ]; then
                chown ${secret.owner}:${secret.group} "${secret.path}"
                chmod ${secret.mode} "${secret.path}"
              fi
            ''
          ) (lib.attrNames cfg.secrets)}
        '';
      };
    }
  );
}
