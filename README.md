# v2raya-tray

A system tray indicator for [v2rayA](https://github.com/v2rayA/v2rayA) on Linux. It shows at a glance whether your VPN is active and which node you are connected to.

v2rayA is a web client: you control it from a browser and it has no tray icon of its own. This small script fills that gap by polling the v2rayA REST API and displaying the result in your panel.

> This is an independent, unofficial companion tool. It is not affiliated with or endorsed by the v2rayA project, and it does not modify v2rayA in any way.

## Features

- Tray icon that changes with the state of v2rayA: the V2RayA logo when active, gray when off, with a badge when paused or in error
- Name of the node that is **active right now** next to the icon, in the tooltip and in the menu, even when v2rayA has several nodes connected
- Menu lists all connected nodes with live latency, the active one first, unreachable ones marked
- Works with v2rayA groups: the main `proxy` group is shown first, other groups are listed separately
- Current mode shown in the menu (`tun`, `tproxy`, `redirect`, system proxy, or proxy ports only)
- Menu shortcut to open the v2rayA web interface
- Credentials stored encrypted, using only the Python standard library
- English and Russian interface, English by default
- No root required, no dependencies beyond GTK bindings and AppIndicator

## Icon states

| Icon | Meaning |
| --- | --- |
| <img src="icons/v2raya-tray-on.svg" width="28" alt="active"> | v2rayA core is running. The label shows the active node, e.g. `VPN: AT-Vienna` |
| <img src="icons/v2raya-tray-off.svg" width="28" alt="off"> | Core is stopped |
| <img src="icons/v2raya-tray-paused.svg" width="28" alt="paused"> | Network is paused (amber pause badge) |
| <img src="icons/v2raya-tray-error.svg" width="28" alt="error"> | Error (red badge): v2rayA is unreachable, login failed, or no account exists yet. The reason is shown in the menu |

<img src="./v2raya-tray.png" width="30%" alt="example">

### Which node is "active"

v2rayA can have several nodes connected at once. The tray shows the one that is actually carrying traffic:

1. **A pinned node.** If a node is pinned in its group, all traffic goes through it, so it is the active one.
2. **A single node.** It is the active one.
3. **Several nodes, none pinned.** v2rayA balances them with the `leastping` strategy, so the active node is the reachable one with the lowest latency. The latency comes from v2rayA's live feed, so the icon switches when the balancer does.

The main group `proxy` always decides the label. Other groups (custom outbounds used by routing rules) are listed in the menu under their own name.

The balancer's pick is made inside the core and is not published by v2rayA, so for case 3 the tray applies the same rule to the same measurements instead of reading the decision itself. If there is no fresh live data (the feed is unavailable, every node is down, or the core has just started), the tray does not guess: it shows the first node with `+N` and a note in the menu, and corrects itself as soon as data arrives.

## How it works

Every few seconds the script:

1. Logs in with `POST /api/login` and keeps the JWT token (it logs in again automatically when the token expires).
2. Reads `GET /api/touch` for the `running` and `networkPaused` flags and the list of connected servers, and resolves node names from the servers and subscriptions in the same response.
3. Reads `GET /api/setting` to display the transparent proxy mode.
4. Keeps a WebSocket connection to `/api/message` (the same live feed the web interface uses) to receive per-node reachability and latency. It reconnects on its own and ignores data older than 20 seconds.

The WebSocket client is a small implementation of RFC 6455 on top of the standard library, so there are still no extra dependencies.

It only reads data. It never starts, stops or changes anything in v2rayA.

## Requirements

- Linux with a desktop environment that supports tray indicators (StatusNotifierItem / AppIndicator)
- Python 3.8 or newer
- PyGObject (`python3-gi`) and the Ayatana AppIndicator GObject bindings
- A running v2rayA instance with an account already created

Install the system packages for your distribution:

```bash
# Debian / Ubuntu
sudo apt install python3-gi gir1.2-ayatanaappindicator3-0.1

# Fedora
sudo dnf install python3-gobject libayatana-appindicator-gtk3

# Arch
sudo pacman -S python-gobject libayatana-appindicator
```

**GNOME note:** GNOME does not show tray icons by default. Install and enable the *AppIndicator and KStatusNotifierItem Support* extension (it is enabled out of the box on Ubuntu). KDE Plasma, XFCE, Cinnamon, MATE and Budgie work without extra steps.

## Installation

```bash
git clone https://github.com/Occisor/v2raya_tray.git
cd v2raya_tray
bash ./install.sh
```

Run the installer with `bash`, not `sh`: it uses bash features that `dash` (the default `sh` on Debian and Ubuntu) does not support.

The installer:

- copies the script to `~/.local/bin/v2raya-tray` and the icons from `icons/` to `~/.local/share/v2raya-tray/icons/`
- asks for language, v2rayA address, username and password, and stores them encrypted (see [Security](#security))
- creates an autostart entry so the icon appears at every login
- runs a connection check

Start it right away without logging out:

```bash
~/.local/bin/v2raya-tray &
```

### Manual installation

```bash
install -Dm755 v2raya_tray.py ~/.local/bin/v2raya-tray
install -d ~/.local/share/v2raya-tray/icons
install -m644 icons/v2raya-tray-*.svg ~/.local/share/v2raya-tray/icons/
~/.local/bin/v2raya-tray --setup
~/.local/bin/v2raya-tray &
```

To autostart it, create `~/.config/autostart/v2raya-tray.desktop`:

```ini
[Desktop Entry]
Type=Application
Name=v2raya tray
Exec=/home/YOUR_USER/.local/bin/v2raya-tray
Icon=/home/YOUR_USER/.local/share/v2raya-tray/icons/v2raya-tray-on.svg
```

## Configuration

Settings live in `~/.config/v2raya-tray/config.json` (or under `$XDG_CONFIG_HOME`). Run `v2raya-tray --setup` to create or update it. You can also edit the non-secret options by hand and restart the icon.

```json
{
  "language": "en",
  "url": "http://127.0.0.1:2017",
  "username": "enc:v1:...",
  "password": "enc:v1:...",
  "interval": 5,
  "show_label": true
}
```

| Option | Default | Description |
| --- | --- | --- |
| `language` | `en` | Interface language: `en` or `ru` |
| `url` | `http://127.0.0.1:2017` | Address of the v2rayA web interface. Include the path prefix if you run v2rayA behind one |
| `username`, `password` | empty | v2rayA account. Stored encrypted; do not edit by hand, use `--setup` |
| `interval` | `5` | Seconds between status checks |
| `show_label` | `true` | Show text next to the icon. Not every panel draws it; KDE, for example, shows only the icon, and the name stays available in the tooltip and menu |

Environment variables `V2RAYA_URL`, `V2RAYA_USERNAME` and `V2RAYA_PASSWORD` override the file, which is handy for testing.

### Command line

| Command | Description |
| --- | --- |
| `v2raya-tray` | Start the tray icon |
| `v2raya-tray --setup` | Interactively set language, address and credentials |
| `v2raya-tray --once` | Print the current status to the terminal and exit (no GUI), useful for diagnostics |

## Icons

The tray icons are built from one master artwork, `icons/v2raya-icon.svg`:

| State | Derived from the master icon by |
| --- | --- |
| active | using it unchanged |
| off | turning the circle gray |
| paused | adding an amber pause badge |
| error | turning the circle gray and adding a red `!` badge |

To use your own artwork, replace `icons/v2raya-icon.svg` (a 512×512 canvas whose background is a two-stop gradient works as is) and regenerate the four state icons, then reinstall:

```bash
python3 tools/make_icons.py
bash ./install.sh
```

The generator uses only plain shapes and gradients, no filters or masks, so every panel can render the result. If the icons are not installed, the tray falls back to generic icons from your system theme.

## Security

The v2rayA username and password are stored encrypted in `config.json`. The encryption uses only the Python standard library: HMAC-SHA256 in counter mode as a stream cipher, with encrypt-then-MAC (HMAC-SHA256) for integrity. The key is a random 32-byte file, `~/.config/v2raya-tray/key` (mode `600`), mixed with `/etc/machine-id`.

What this protects against: the config file leaking on its own (a backup, a dotfiles repository, a screenshot), or being copied to another machine.

What it does not protect against: someone who can already run code as your user. The icon has to decrypt the credentials unattended at login, so the key necessarily lives on the same machine. If your threat model includes that, use a dedicated low-privilege v2rayA account for the tray and keep v2rayA bound to `127.0.0.1` (`--address 127.0.0.1:2017`).

The cipher is a small custom construction built from standard primitives because the standard library offers no AES. If you need something audited, use your desktop keyring instead.

If the `key` file is lost or changed, the icon shows an error with a hint; run `v2raya-tray --setup` to enter the credentials again.

If you have an older plaintext `config.json`, it is encrypted in place the first time the script runs.

## Updating

Pull the new version and run the installer again. It replaces the script and the icons and leaves your existing configuration untouched. Always run the installer rather than copying only the script, so the icons are updated too.

```bash
git pull
bash ./install.sh
pkill -f v2raya-tray; ~/.local/bin/v2raya-tray &
```

## Uninstallation

```bash
# 1. stop the running icon
pkill -f v2raya-tray

# 2. remove the program and the autostart entry
rm -f ~/.local/bin/v2raya-tray
rm -f ~/.config/autostart/v2raya-tray.desktop

# 3. remove the configuration (encrypted credentials and key) and icons
rm -rf ~/.config/v2raya-tray
rm -rf ~/.local/share/v2raya-tray
```

If you set `XDG_CONFIG_HOME` or `XDG_DATA_HOME`, the paths are relative to those directories instead of `~/.config` and `~/.local/share`.

The system packages (`python3-gi`, AppIndicator) are shared with other applications, so you can keep them. To remove them anyway, for example on Debian/Ubuntu:

```bash
sudo apt remove python3-gi gir1.2-ayatanaappindicator3-0.1
```

Uninstalling the tray icon does not affect v2rayA itself.

## Troubleshooting

**No icon appears.** On GNOME, make sure the AppIndicator extension is installed and enabled. Then check that the script runs: `v2raya-tray --once` should print a status line.

**The tray shows a generic system icon instead of the V2RayA one.** The icons are not installed. Run `bash ./install.sh` again (or copy `icons/v2raya-tray-*.svg` to `~/.local/share/v2raya-tray/icons/`) and restart the icon.

**`./install.sh: Illegal option -o pipefail`.** You ran it with `sh`. Use `bash ./install.sh`.

**The icon shows the first node followed by `+N`, and the menu says the active node is not detected.** The live latency feed is not delivering data. Give it a few seconds after v2rayA starts. If it persists, check that the web interface is reachable at `url` from the same address (a reverse proxy must pass WebSocket connections through), and that v2rayA runs its bundled `v2raya-core`, which is the variant that publishes this feed. Pinning a node in its group always makes the active node certain.

**Red icon, "v2rayA is unreachable".** Check that the service is running (`systemctl status v2raya`) and that `url` in the config matches the address v2rayA listens on.

**Red icon, "Login failed".** Wrong username or password. Run `v2raya-tray --setup`.

**Red icon, "v2rayA has no account yet".** Open the v2rayA web interface and create the administrator account first.

**Red icon, "Cannot decrypt credentials".** The `key` file next to the config was changed or deleted, or the config was copied from another machine. Run `v2raya-tray --setup`.

**`ModuleNotFoundError` / missing library message.** Install the system packages listed in [Requirements](#requirements).

## Files

| File | Purpose |
| --- | --- |
| `v2raya_tray.py` | The whole application: API client, encryption, tray UI |
| `install.sh` | Installer: copies the script and icons, runs setup, adds autostart |
| `icons/v2raya-icon.svg` | Master artwork |
| `icons/v2raya-tray-*.svg` | Generated icons, one per state (what the tray loads) |
| `tools/make_icons.py` | Generates the state icons from the master artwork |
| `v2raya-tray.png` | Screenshot used in this README |
| `LICENSE` | MIT license |

## Credits

Built for [v2rayA](https://github.com/v2rayA/v2rayA), a web client for an Xray-based core with transparent proxy support. Please follow v2rayA's own terms and local laws when using it.

<a href="https://www.donationalerts.com/r/sociophobenoob"><img src="https://img.shields.io/badge/Donate-DonationAlerts-F57D07" /></a>
