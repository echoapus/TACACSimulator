# Python TACACS+ server

A small Python 3.11+ server with a web user administration portal. No third-party dependencies.

Features:

- ASCII interactive login and PAP login.
- Add, update, disable, delete users, reset passwords, and set privilege levels 0–15.
- SQLite storage with salted scrypt password hashes for device users; the portal requires no login.
- Shell/exec authorization and exact full-command allowlists. Empty allowlists deny all commands.
- Durable accounting records, with the latest 50 displayed in the portal.
- Manage device IPv4 addresses and shared secrets in the portal; unconfigured devices and unobfuscated packets are dropped.

## Install on Linux

Requires Python 3.11+ (with SQLite and scrypt), Bash, and the standard `useradd` and `setpriv` utilities. For automatic startup, systemd must be running. The installer does not download packages.

```bash
sudo ./install.sh
# Optional alternative location:
sudo ./install.sh --install-dir /opt/my-tacacsim
```

The installer asks for the web binding port, web binding IPv4 address (default `127.0.0.1`), whether to enable a systemd service. TACACS+ listens on `0.0.0.0:49`; use the portal to configure trusted devices. Select `0.0.0.0` for web access through other interfaces on your private trusted LAN.

Default files:

- `/opt/tacacsim/bin/tacacsim`: launcher.
- `/opt/tacacsim/config.env`: protected web settings.
- `/opt/tacacsim/data/tacacs.sqlite3`: users, device secrets, and accounting.
- `/etc/systemd/system/tacacsim.service`: installed only if service mode is selected.

The service runs as the unprivileged `tacacsim` account with the capability to bind port 49. Code and configuration remain root-owned; only the data directory is service-writable. The manual launcher also drops root privileges using `setpriv`. Listener settings are stored in the protected config file.

In service mode, installation prints systemd's actual enable output and service status after checking portal readiness, followed by:

```text
Installed: /opt/tacacsim/bin/tacacsim
Web UI: http://localhost:8080
Manual start: sudo /opt/tacacsim/bin/tacacsim
Uninstall: sudo /opt/tacacsim/uninstall.sh --install-dir /opt/tacacsim
```

If service mode is declined, installation prints `Service: not installed (manual start only).` and the same summary. Start it with the printed manual command. Do not run the manual instance alongside the service; both use the same ports. For service management:

```bash
sudo systemctl status tacacsim.service
sudo journalctl -u tacacsim.service -f
sudo systemctl restart tacacsim.service
```

Use `sudoedit /opt/tacacsim/config.env` to adjust installed web settings, then restart the service. The file uses Bash assignment syntax. For service mode choose a persistent installation path outside home and temporary directories because of the service filesystem protections. Only one installation/service is supported; reinstalling over existing code/config is refused.

### Uninstall

Stop any manually started instance first. Uninstall automatically disables and stops the installed service. By default it removes the application and web config but **preserves the database**:

```bash
sudo /opt/tacacsim/uninstall.sh --install-dir /opt/tacacsim
```

Reinstall into the same location to reuse the preserved database. To permanently delete users, device secrets, and accounting as well, explicitly add `--purge`:

```bash
sudo /opt/tacacsim/uninstall.sh --install-dir /opt/tacacsim --purge
```

The system account and unrelated files are retained. Existing source-checkout databases and `clients.json` files are not automatically copied; stop the old instance before deliberately migrating its SQLite database to the installed data directory, setting ownership to `tacacsim:tacacsim` and permissions to `600`.

## Run

```bash
python3 server.py --tacacs-port 4949
```

Open http://127.0.0.1:8080; no portal login is required. Create device users in the portal. Under **Device shared secrets**, add each device’s source IPv4 address and a unique secret of 16–255 printable ASCII characters without spaces. Configure the same secret on the device. No default passwords or device users are created.

For network devices, use `--tacacs-host <server-management-IPv4> --tacacs-port 49`, and configure each device with the same shared secret as its entry in the portal. Binding port 49 may require `CAP_NET_BIND_SERVICE` or a port-forwarding rule; run the service as an unprivileged account. Both listeners default to loopback. Device configuration must request TACACS+ login, exec/command authorization, and accounting as appropriate. Device additions, secret updates, and device deletions persist in SQLite and apply immediately to new connections. In-progress sessions retain their original secret. Listener settings require a restart.

Existing installations using `clients.json` can import their devices once:

```bash
python3 server.py --clients clients.json --tacacs-port 4949
```

The import adds missing devices and preserves existing database secrets. Subsequent starts should omit `--clients` and use the portal for changes. Reimporting a file adds any devices deleted since its previous import. The `clients.example.json` file is an optional import template.

The responsive dashboard provides user/device totals, anchor navigation, expandable management rows, and readable accounting event names. Expand **Add a network device** to configure a device. Delete actions sit behind an expandable confirmation step.

The portal supports updating existing users by expanding their row. A blank password preserves the current hash. Disabling or deleting a user prevents subsequent authentication and authorization; it does not terminate existing device sessions.

## Authorization policy

Enabled users may obtain a shell with their stored privilege level. Explicit commands must exactly match an allowlist line, for example `show version` or `show interfaces`. Wildcards are not interpreted. The server replaces authorization attributes, including privilege, with the stored policy. Unknown services, unauthenticated authorization methods, and unknown attributes are denied. If a device sends additional mandatory attributes, verify compatibility before use.

Configure command authorization on the device for every relevant command privilege level: a command allowlist cannot protect commands that the device executes without consulting this server. Authorization trusts the configured network device's assertion that a user was authenticated; TACACS+ does not link authentication and authorization sessions.

## Security and scope

This is a small starting implementation for a controlled management network, not a hardened production AAA appliance. The portal is intended for a private trusted LAN and has no authentication: anyone who can reach it can manage users and device secrets and view accounting. Bind it to a trusted management interface with `--web-host <server-management-IPv4>` or keep the default loopback binding. CSRF protection and form validation remain enabled. Protect device traffic with a private network or VPN: legacy TACACS+ obfuscation is not modern transport encryption. Firewall port 49 to configured devices. The shared-secret algorithm and packet layouts follow [RFC 8907](https://www.rfc-editor.org/rfc/rfc8907.html); full RFC conformance is not claimed.

Connections have a 10-second idle timeout and concurrent connection limits. There is no persistent login lockout or application-level rate limiter; apply network/proxy throttling. IPv6, CHAP/MS-CHAP, enable-password flows, password-change packets, and single-connection multiplexing are not implemented. The server closes each connection after one session. Only ASCII usernames from the portal's documented character set are supported.

Back up the SQLite database securely; it contains password hashes, recoverable device shared secrets, and accounting metadata. Device secrets must be recoverable for TACACS+ packet processing; they are never displayed in the portal or included in its HTML. Accounting is retained until an operator archives or deletes it; there is no automatic retention job. New files are created with owner-only permissions; restrict permissions yourself if using an existing database.

## Verify

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile server.py
bash -n install.sh uninstall.sh
```

Tests exercise the real request handlers using in-memory HTTP and encrypted TACACS+ exchanges, including PAP, interactive ASCII, authorization denials, accounting, invalid packets, portal access without credentials, CSRF, user CRUD, and device-secret creation, rotation, deletion, persistence, and validation. They do not bind network sockets. Validate real TCP listeners and your router's attribute conventions in a lab before deployment.

Installer tests isolate files in a temporary directory and mock account/systemd commands, covering manual and service installation, input validation, readiness failure, preservation, and purge. They require a root test process and skip otherwise; they do not create real users or services. Real systemd startup and network binding still require validation on a Linux host.
