# Docker collector (agent 1.6.2)

The agent can report the Docker containers on its own host, under the host's own identity, so they appear on the host's **Containers** tab and the Containers pages.
It is **off by default**.

## What it reads (read-only)

Over the Docker unix socket, only `GET` requests:

* `/containers/json?all=1` and `/containers/<id>/json`: name, image, state, privileged, user, host network / PID, read-only root filesystem, added capabilities, mounts (`source:destination`). Environment variables, labels and command lines of the container are **not** copied.
* `/images/json`: image tags, digest, size, and which containers use each image. No package lists (the separate Docker collector service can add SBOM files; the agent cannot).
* `/events` (container events): start, die, exec_create, exec_start, oom, kill, destroy. Exec command lines are redacted on the host before they leave it.

The code refuses any other method or path (`DockerConn.request`), and the unit test checks that. The socket itself cannot enforce read-only.

## Enabling it

1. Give the service account access to the socket. **The `docker` group is root-equivalent**; read the warning in `backend/agent/docker-collector/docker-access.conf`, then install that drop-in (it ships in the Linux packages: `/opt/siem-agent/docker-collector/docker-access.conf` for the .deb, `docker-collector/` inside the tar.gz). The installer rewrites `siem-agent.service` on upgrade but leaves drop-ins alone.
2. In `/etc/siem-agent/config.json` set
   ```json
   "collectors": { "docker": { "enabled": true } }
   ```
   Optional keys: `socket` (default `/var/run/docker.sock`), `interval_s` (300, minimum 60), `events` (true), `exclude_name_regex` (list), `max_containers` (500), `max_images` (500).
3. `sudo systemctl daemon-reload && sudo systemctl restart siem-agent`.

The heartbeat carries a `docker` sensor: `ok` with counts, `permission_denied` (the service account is not in the group), `not_found` (Docker not installed or not running, or the socket path is wrong), `error`, or `unsupported` (Windows, macOS).

## Verified and not verified

* Verified: against a **fake** Docker daemon on a unix socket in `backend/tests/test_agent_docker.py` (GET only, schema-valid events, environment variables not sent, exec redaction, event de-duplication on reconnect, missing / unreadable socket).
* **Not** verified: a real Docker daemon, rootless Docker or Podman sockets, Python 2.7 (the code is written for it, no 2.7 interpreter was available), and the console pages with data from this collector.
* Hosts that also run the separate Docker collector service would report the same containers twice, under two assets. Use one or the other per host.
