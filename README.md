# wrota

```
   ∧＿∧
  ( ･ω･)
  ＿|　⊃／(＿＿_
／　└-(＿＿＿_／
 ￣￣￣￣￣￣￣
```

secrets management for nix, designed for zero-touch embedded deployments

wrota encrypts secrets at rest and re-encrypts them per-device at build time. each device gets a unique keypair, so compromising one device doesn't expose secrets for others. private keys never enter git or the nix store.

the name comes from polish for "gate."

---

### the problem  `>_<`

you want secrets in your nix config (wifi passwords, api keys, certificates) but you can't commit them in plaintext. existing solutions like agenix require you to manage host keys manually, re-key secrets when adding devices, and often keep keys in the repo.

wrota takes a different approach: secrets are encrypted to your key in the repo, then re-encrypted to each device's key when you build. keys live in `~/.local/share/wrota/` — never in your repo. you inject them into images post-build.

---

### how it works  `^_^`

```
~/.local/share/wrota/keys/<project-id>/
|
|-- master.key        <- decrypts secrets, re-encrypts bundles
|-- device-a.key      <- injected into device-a's image
+-- device-b.key      <- injected into device-b's image


project/
|
|-- wrota.toml        <- config + public keys (committed)
|-- secrets/          <- age-encrypted (committed)
+-- *.bundle          <- per-device bundles (committed)


device (after inject):
|
|-- /etc/wrota/key    <- device private key
+-- /run/secrets/*    <- decrypted at boot (tmpfs)
```

**what goes where:**

```
+------------------+   +------------------+   +------------------+
|    your git      |   |   your machine   |   |     device       |
+------------------+   +------------------+   +------------------+
| - config         |   | - master.key     |   | - device.key     |
| - public keys    |   | - all device     |   | - its bundle     |
| - encrypted      |   |   keys           |   |                  |
|   secrets        |   |                  |   |   (only its      |
| - bundles        |   |                  |   |    own key!)     |
+------------------+   +------------------+   +------------------+
```

**the flow:**

```
    your master key              device keypair
          |                            |
          v                            v
    [secrets.toml]  -------->  [device.bundle]  -------->  /run/secrets/*
      encrypted                  re-encrypted                plaintext
      to you                     to device                   on device
```

secrets never leave your machine in plaintext. each device only has its own private key and can only decrypt secrets assigned to it.

---

### quick start  `o_o`

```bash
nix shell github:karol-broda/wrota

wrota init
wrota identity generate
wrota device new kitchen-sensor
wrota secret set wifi_password --value "hunter2"
wrota device add-secret kitchen-sensor wifi_password
wrota bundle kitchen-sensor --output kitchen-sensor.bundle
```

keys go to your keystore, not the project:

```bash
wrota keys list
# keystore: ~/.local/share/wrota/keys/a1b2c3d4/
#   master.key
#   kitchen-sensor.key
```

---

### deploying to devices  `^.^`

**inject key into disk image:**

```bash
nix build .#images.kitchen-sensor
wrota inject result/nixos.img --device kitchen-sensor
```

**or provision manually:**

```bash
wrota keys export kitchen-sensor | ssh root@device "cat > /etc/wrota/key"
```

**or decrypt directly:**

```bash
wrota decrypt kitchen-sensor.bundle /etc/wrota/key -o /run/secrets
```

---

### nixos integration  `:3`

```nix
{
  inputs.wrota.url = "github:karol-broda/wrota";

  outputs = { wrota, ... }: {
    nixosConfigurations.kitchen-sensor = {
      modules = [
        wrota.nixosModules.default
        {
          wrota = {
            enable = true;
            package = wrota.packages.x86_64-linux.default;
            device = "kitchen-sensor";
            bundlePath = ./devices/kitchen-sensor.bundle;
            secrets = {
              wifi_password.earlyBoot = true;
              mqtt_token = {};
            };
          };
        }
      ];
    };
  };
}
```

secrets marked `earlyBoot = true` decrypt in initrd, before networking starts.

---

### secret groups  `=^.^=`

for fleets with shared credentials:

```bash
wrota secret group network --secrets wifi_ssid wifi_password --early-boot
wrota secret group mqtt --secrets mqtt_broker mqtt_token

wrota device new sensor-1 --groups network mqtt
wrota device new sensor-2 --groups network mqtt
```

each device gets its own bundle containing only the secrets it needs.

---

### security  `>_>`

```
+---------------------------------------------------------------+
|                                                               |
|   device A's key  --X-->  device B's bundle    nope!          |
|                                                               |
|   device A can NOT decrypt device B's secrets.                |
|   compromising one device doesn't expose the others.          |
|                                                               |
+---------------------------------------------------------------+
```

- private keys **never** enter git, the nix store, or build outputs
- keys live in `~/.local/share/wrota/` (override with `$WROTA_KEYS_DIR`)
- `wrota inject` writes keys into disk images *after* nix builds — keeps builds reproducible
- on device, secrets decrypt to `/run/secrets/` (tmpfs) — plaintext never hits disk

---

### syncing keys with 1password  `^_~`

for teams or multi-machine setups, sync keys to an external secret manager:

```toml
# wrota.toml
[sync]
backend = "1password"
vault = "wrota"
auto_push = true
```

with `auto_push = true`, keys sync automatically when created:

```bash
wrota device new sensor-3
# created device: sensor-3
#   recipient: age1...
#   key: ~/.local/share/wrota/keys/.../sensor-3.key
#   synced to 1password
```

**manual sync:**

```bash
wrota sync status           # compare local vs remote
wrota sync push --master    # push all keys including master
wrota sync pull             # pull keys from remote
```

**on a new machine**, pull keys after cloning:

```bash
git clone myrepo && cd myrepo
wrota sync pull --master    # restore all keys from 1password
```

requires [1password cli](https://developer.1password.com/docs/cli/) (`op`).

---

### commands  `._. `

| command | what it does |
|---------|--------------|
| `wrota init` | create config in current directory |
| `wrota identity generate` | create master keypair |
| `wrota device new <name>` | create device with keypair |
| `wrota secret set <name>` | add or update a secret |
| `wrota secret group <name>` | create a secret group |
| `wrota device add-group <d> <g>` | assign device to group |
| `wrota bundle <device>` | generate encrypted bundle |
| `wrota decrypt <bundle> <key>` | decrypt bundle to directory |
| `wrota inject <image> --device` | inject key into disk image |
| `wrota keys list` | show keystore location |
| `wrota keys path <device>` | print path to device key |
| `wrota keys export <device>` | print device key to stdout |
| `wrota sync status` | compare local and remote keys |
| `wrota sync push` | push keys to secret manager |
| `wrota sync pull` | pull keys from secret manager |
| `wrota sync list` | list keys in secret manager |

---

### development  `*_*`

```bash
nix develop
just check      # cargo tests
just check-all  # includes nixos vm tests
```

---

### license

mit
