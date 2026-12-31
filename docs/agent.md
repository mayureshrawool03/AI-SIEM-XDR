# KAVACH agent (1.6.2)

One Python file (`backend/agent/siem_agent.py`, standard library only, Python 2.7.9+ / 3.4+ on Linux, 3.8+ on macOS and Windows). It reads logs, file integrity, inventory, system logs and (Linux, optional) auditd records and sends them to the ingest service over **verified TLS 1.2+**. There is no insecure mode: a Python that cannot verify the server's certificate does not send anything.

## What is supported, and what has been verified

Supported platforms are the ones the code and the console's package catalogue (`backend/api/src/agentpkg.js`) name. "Verified" is what was actually built and run (2026-11-30); everything else is *expected* to work but has not been run.

| Platform | Architectures named in the repository | Package | Verified |
|---|---|---|---|
| Linux (systemd) | x86_64, aarch64, armv7l | `.deb`, `.tar.gz` | **Debian 12, aarch64, Python 3.11, real systemd**: install, enroll, report, outage and recovery, upgrade, remove, reinstall, purge (51 checks). x86_64 and armv7l: not run (the agent is architecture-independent Python, but nothing was run there). |
| Linux (SysV init, no systemd) | same | `.deb`, `.tar.gz` | **Debian 12, aarch64**: same 51 checks with the SysV script. RHEL 6 / CentOS 6 / Ubuntu 12.04 (Python 2.7): the Python 2.7.18 interpreter was run for `--version`, `--check-tls`, `--status`, bad-config handling only; the service was **not** run on 2.7. |
| RHEL / Rocky / Alma / SUSE | (same) | `.tar.gz` only | **Not run.** The installer is plain `sh`; no RPM exists (see below). |
| macOS | arm64, x86_64 | `.pkg`, `.tar.gz` | The `.pkg` was **built** and its contents and scripts inspected on a Mac. **Not installed**: the build host is an enrolled production Mac, so the installer and launchd service were not run. |
| Windows | amd64 | `.zip` (PowerShell installer) | **Not run** (no Windows host, no PowerShell). The new installer code is unexecuted. |

No `.rpm` and no `.msi` are provided: `rpmbuild` could not be used here (the container's package repository was unreachable through this network's TLS interception, and TLS checks were not turned off to get around it), and no WiX toolchain exists. `scripts/build_agent_packages.py --formats rpm` is opt-in and **untested**.

Nothing is signed. `SHA256SUMS` only detects corruption. Package *authenticity* for the deployment console is the Ed25519 manifest made by `scripts/sign-agent-manifest.cjs` with a key you hold. The `.pkg` is not signed or notarized (see macOS).

## Prerequisites

* Server: the ingest service reachable over HTTPS (default port 8482) and its **public** CA certificate (PEM). Never give a host a private key.
* An enrollment token from the console (Administration > Agents & enrollment). It is single-use (or limited-use for a group token) and expires.
* Linux: root; Python as above with the `ssl` module; `systemd` *or* a SysV init. The `.deb` depends on `python3`.
* macOS: root; Python 3.8+. The installer prefers Apple's `/usr/bin/python3` (Command Line Tools, root-owned) because the service runs as root.
* Windows: elevated PowerShell; Python 3.8+ for all users from python.org (the Microsoft Store stub is rejected).

## Install

The token is never a command-line option of the Linux/macOS installers: put it in `SIEM_ENROLL_TOKEN` for that one command or type it when asked (input hidden). Nothing writes it to disk; the config and the identity file never contain it.

### Debian / Ubuntu (`.deb`)

```sh
sudo apt install ./siem-agent_1.6.2_all.deb          # files only: nothing is enrolled or started yet
sudo SIEM_ENROLL_TOKEN=enr_xxxxxxxx siem-agent-enroll --server https://siem.example.internal:8482 --ca /path/to/server-ca.pem
```

`siem-agent-enroll` checks everything first (Python, the CA file, TLS policy), enrolls, starts the service and **proves** it works: it only reports success when the server accepted the agent's credential.

### Any Linux (`.tar.gz`)

```sh
tar xzf siem-agent-1.6.2-linux.tar.gz && cd siem-agent-1.6.2
sudo SIEM_ENROLL_TOKEN=enr_xxxxxxxx sh install.sh --server https://siem.example.internal:8482 --ca ./ca.pem   # ca.pem is included when the package was built with --ca
```

Options: `--python /path/to/python` (otherwise the interpreter of a previous install, then python3, python2.7, python). systemd hosts get `siem-agent.service` (runs as the `siem-agent` user, hardened); hosts without systemd get `/etc/init.d/siem-agent` (runs as root) plus a logrotate entry.

### macOS (`.pkg` or `.tar.gz`)

```sh
sudo installer -pkg siem-agent-1.6.2-macos.pkg -target /       # files only
sudo SIEM_ENROLL_TOKEN=enr_xxxxxxxx /usr/local/sbin/siem-agent-enroll --server https://siem.example.internal:8482 --ca /path/to/server-ca.pem
```

The `.pkg` is **unsigned and not notarized**: installing it with `installer` in Terminal works; double-clicking an unsigned package may make Gatekeeper ask you to approve it in System Settings > Privacy & Security (not tested). The tarball route is `sudo SIEM_ENROLL_TOKEN=... sh install-macos.sh --server ... --ca ...`. The agent runs as a root launchd daemon (`com.siem.agent`) because the unified log, process sockets and protected files need it. Grant the Python you use "Full Disk Access" if monitored paths are protected.

### Windows (`.zip`)

In an elevated PowerShell (the zip carries the Mark of the Web if downloaded: run `Get-ChildItem -Recurse . | Unblock-File` first, or use `-ExecutionPolicy Bypass` for this one run):

```powershell
Expand-Archive siem-agent-1.6.2-windows.zip .; cd siem-agent-1.6.2
$env:SIEM_ENROLL_TOKEN = 'enr_xxxxxxxx'
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Server https://siem.example.internal:8482 -CaFile .\ca.pem
Remove-Item Env:\SIEM_ENROLL_TOKEN
```

Installs to `%ProgramFiles%\SiemAgent`, keeps configuration, identity, spool and `agent.log` in `%ProgramData%\SiemAgent` (ACL: SYSTEM and Administrators only), and registers the scheduled task `SiemAgent` (SYSTEM, at boot, restarts).

### Several machines

`scripts/make-enroll-kit.sh`, `scripts/rollout.py`, the Ansible playbook and the MDM scripts (README "Enrolling many devices") call these same installers. The console's *Agent deployment* flow uses the signed `.tar.gz` / `.zip` built by `scripts/build-agent-package.sh`.

## Upgrade

Install the new package over the old one. An enrolled host **keeps** its configuration, identity and unsent data and needs no token:

* `.deb`: `sudo apt install ./siem-agent_<new>_all.deb` (the package's post-install step refreshes the service and restarts the agent).
* `.tar.gz` / macOS / Windows: run the installer again with no arguments (`sudo sh install.sh`, `sudo sh install-macos.sh`, `.\install-windows.ps1`). It reuses the interpreter the service already uses, replaces the program, refreshes the service definition, restarts, and verifies.

On Windows an upgrade now stops the running agent first (an earlier installer left the old code running until the next reboot).

## Uninstall

| | removes program and service | keeps configuration + identity + unsent data | removes everything |
|---|---|---|---|
| Linux `.deb` | `sudo apt remove siem-agent` | yes | `sudo apt purge siem-agent` |
| Linux `.tar.gz` | `sudo sh uninstall.sh` | yes | `sudo sh uninstall.sh --purge` |
| macOS | `sudo sh /opt/siem-agent/uninstall-macos.sh` | yes | `... --purge` |
| Windows | `.\uninstall-windows.ps1` | yes | `.\uninstall-windows.ps1 -Purge` |

Keeping the identity means a reinstall continues as the **same** agent without a token. `--purge` deletes it; the host must be enrolled again with a new token. Either way, **revoke the agent in the console** (Administration > Agents): removing it from the host does not tell the server. The macOS `.pkg` has no uninstaller of its own; use the script above.

## Configuration

| | Linux / macOS | Windows |
|---|---|---|
| config | `/etc/siem-agent/config.json` | `%ProgramData%\SiemAgent\config.json` |
| CA certificate | `/etc/siem-agent/ca.pem` | `%ProgramData%\SiemAgent\ca.pem` |
| identity, spool | `/var/lib/siem-agent/` (0700) | `%ProgramData%\SiemAgent\state` |
| program | `/opt/siem-agent/` | `%ProgramFiles%\SiemAgent` |
| log | journal (systemd), `/var/log/siem-agent.log` (SysV, macOS) | `%ProgramData%\SiemAgent\agent.log` |

Defaults and every key are in `config.example.json` / `config.macos.example.json` / `config.windows.example.json`; a key you omit keeps its default. Apply a prepared profile with `siem_agent.py --config <file> --apply-profile profiles/<name>.json` (allow-listed keys only). After editing, restart the service. Environment overrides: `SIEM_SERVER_URL`, `SIEM_CA_FILE`, `SIEM_STATE_DIR`.

Secrets: the **only** credential on the host is `identity.json` (mode 0600, state directory 0700, owned by the service account). The enrollment token is used once and is not stored. A configuration with a leftover `enrollment_token` key has it removed at enrollment.

## Service management

| | Linux (systemd) | Linux (SysV) | macOS | Windows |
|---|---|---|---|---|
| status | `systemctl status siem-agent` | `/etc/init.d/siem-agent status` | `sudo launchctl print system/com.siem.agent` | `Get-ScheduledTask SiemAgent \| Get-ScheduledTaskInfo` |
| restart | `sudo systemctl restart siem-agent` | `sudo /etc/init.d/siem-agent restart` | `sudo launchctl kickstart -k system/com.siem.agent` | `Stop-ScheduledTask SiemAgent; Start-ScheduledTask SiemAgent` |
| logs | `journalctl -u siem-agent -n 100` | `tail -n 100 /var/log/siem-agent.log` | `tail -n 100 /var/log/siem-agent.log` | `Get-Content -Tail 100 $env:ProgramData\SiemAgent\agent.log` |

On SIGTERM (stop/restart) the agent writes its buffered events to the spool before exiting; the next start sends them.

## Verify that it is reporting

On the host, as the user that can read the state (root):

```sh
sudo python3 /opt/siem-agent/siem_agent.py --config /etc/siem-agent/config.json --status
```

It reads the configuration and identity, counts batches waiting in the spool, makes one verified TLS connection and sends **one empty authenticated request**, then prints `ok` or `PROBLEM` per item and exits `0` (healthy), `1` (a problem) or `2` (not enrolled). It changes nothing and sends no events. In the console, the host appears under **Hosts** and its heartbeat keeps updating (Host Overview shows the agent version and what each collector stored). The installers run this same check as their last step.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `enrollment failed: HTTP 401` | Token wrong, already used or expired. Make a new one. A failed enrollment leaves no identity. |
| `CERTIFICATE_VERIFY_FAILED`, or `--status` says *TLS verification failed* | `ca.pem` is not the CA that signed the server certificate, or the server name is not in that certificate (use the name it contains, not an IP, or fix `/etc/hosts`). The agent will not bypass this. |
| `TLS policy NOT satisfiable` | This Python lacks TLS 1.2 or certificate checks. Install a newer Python and pass `--python`. |
| `identity.json ... cannot be read` | The service account does not own the state directory (`chown -R siem-agent /var/lib/siem-agent` on systemd hosts). The agent will **not** re-enroll over an identity it cannot read. |
| `identity.json is damaged` | `uninstall --purge`, revoke the old agent, enroll again. |
| `config.json is not valid JSON` | The message names the file; fix or restore it from `config.example.json`. The service keeps restarting until you do. |
| `--status`: the server **REJECTED** the credential | The agent was revoked or the server database was reset. Enroll again with a new token. |
| spool grows, `--status` says *cannot reach* | Network or firewall to the ingest port, or the server is down. Events wait on disk (64 MB by default, oldest dropped first; the count is in the heartbeat's `dropped_events`) and are sent when it returns. |
| `spool write failed` in the log | The disk is full or the state directory is not writable. Events are counted as dropped instead of being lost silently. |
| Service won't start after install on RHEL-family | Check `journalctl -u siem-agent`. The installer only lists groups that exist on the host. |
| Windows: nothing reports after an upgrade done with an older installer | Run the new `install-windows.ps1` (it stops the old process first), or reboot. |

## Building the packages

```sh
python3 scripts/build_agent_packages.py --ca /path/to/server-ca.pem          # deb, pkg (on a Mac), linux/macos tar.gz, windows zip
python3 scripts/build_agent_packages.py --formats deb,linux-tar              # a subset
sh scripts/build-agent-package.sh --version 1.6.2 --platform linux --ca ca.pem   # the same archive for the console's signed-package flow
```

Output: `dist/agent-<version>/` (`siem-agent_<v>_all.deb`, `siem-agent-<v>-macos.pkg`, `siem-agent-<v>-{linux,macos}.tar.gz`, `siem-agent-<v>-windows.zip`, `SHA256SUMS`). `--ca` takes the server's **public** certificate and refuses a file with a private key. The builder refuses a version that differs from `VERSION` in `siem_agent.py`. The deb and the archives are byte-for-byte reproducible (times from `SOURCE_DATE_EPOCH` or the last commit); the `.pkg` (Apple's tool) is not guaranteed to be. Bump `VERSION` in `siem_agent.py` for every release.

## Tests

* `python3 -m pytest backend/tests/test_agent_install.py` (40): enrollment, `--status`, retry and duplicates against a stand-in ingest over real TLS, damaged identity, full disk, bad config, script syntax, package contents and reproducibility.
* `sh scripts/test-agent-packages-docker.sh [dist/agent-<v>]` (SysV) and `sh scripts/test-agent-packages-systemd.sh` (real systemd): install the `.deb` and the tarball in a throw-away Debian container against a stand-in ingest. They need Docker and touch nothing outside the container.
* The stand-in server (`backend/tests/fake_ingest.py`) is **not** the real ingest service. The agent has not been re-run against the full stack for this change.

## Known limits

* The Windows installer, the macOS service and the `.pkg` installation were not run. Treat first installs there as a pilot on one machine.
* The systemd unit limits the service to `MemoryMax=128M` and `CPUQuota=25%`. Whether a large inventory exceeds that on a big host has not been measured; if the service is killed repeatedly (`journalctl -u siem-agent`), raise it in a drop-in file.
* The systemd service runs as an unprivileged user with only `CAP_DAC_READ_SEARCH`. Whether every collector (inventory of other users' processes, the optional auditd reader, which needs read access to `/var/log/audit/audit.log`) has what it needs under that restriction was not checked on a real workload; a collector that cannot see something reports it in the heartbeat. Pre-existing design, unchanged here.
* Delivery is at-least-once: each event has a stable `event_id` created before it is spooled, and a retried batch reuses it, so the server can drop duplicates. A hard power loss can lose the last unflushed seconds (no `fsync`).
* On Windows, stopping the scheduled task kills the process, so up to `flush_interval_s` seconds of buffered events can be lost on a stop (a clean SIGTERM on Linux/macOS loses none).
* Linux hosts older than the Python versions above, and RPM-family packaging, are not covered.
