# Configuration assessment

Console: **Endpoint security > Configuration Assessment** (`#/sca`). One finding: `#/sca?finding=CFG-…`. Reading needs `read`; step marks, feedback and source retrieval need `triage`; AI suggestions need `ai`. KAVACH never changes a system, restarts a service or runs a command.

## Supported platforms

| Platform | Data comes from | Checks |
|---|---|---|
| Linux server | agent 1.5.0+, `collectors.configuration` (every hour) | 8 `LNX-*` checks |
| Windows Server | agent 1.5.0+ | 6 `WIN-*` checks |
| Docker | Docker collector | `CTR-001` … `CTR-008` |
| Kubernetes | Kubernetes collector | `K8S-001` … `K8S-007`, `K8S-RBAC-001` … `005` |

**Linux:** ubuntu 20.04/22.04/24.04/26.04, debian 11/12/13, rhel 8/9/10, rocky 8/9/10, almalinux 8/9/10, centos 8/9/10 (for the RHEL family any minor release). **Windows:** Server 2016, 2019, 2022, 2025 by build number; client editions are not assessed. **macOS is not assessed.** Any other system produces no results and is listed as not assessed.

**Benchmarks.** These are KAVACH's own checks. **No CIS Benchmark is implemented, bundled or verified**, and no compliance result is claimed. The Docker and Kubernetes checks keep the reference text they already carried (for example `CIS Docker 5.4`); it is shown as *stored with the check, not retrieved or verified*, because the benchmark text and version are not stored. Server checks cite no benchmark.

### Server checks

The agent only **reads** a fixed list (`/proc/sys`, the sshd configuration files, the mode of `/etc/shadow`, named registry values). It runs no command for this. The **processor** decides. A value that cannot be read, or whose meaning when missing is not certain, is **not evaluated**, never pass or fail.

| Check | Platform | Setting | Passes when | Severity |
|---|---|---|---|---|
| `LNX-SYS-001` | Linux | `kernel.randomize_va_space` | 2 | medium |
| `LNX-SYS-002` | Linux | `fs.protected_symlinks` | 1 | medium |
| `LNX-SYS-003` | Linux | `fs.protected_hardlinks` | 1 | medium |
| `LNX-SYS-004` | Linux | `net.ipv4.tcp_syncookies` | 1 or 2 | low |
| `LNX-SYS-005` | Linux | `net.ipv4.conf.all.accept_redirects` | 0 | low |
| `LNX-SSH-001` | Linux | `sshd.permitemptypasswords` | no | critical |
| `LNX-SSH-002` | Linux | `sshd.permitrootlogin` | no, prohibit-password or forced-commands-only | high |
| `LNX-PERM-001` | Linux | `file.shadow_mode` | no permission for others | critical |
| `WIN-CFG-001` | Windows | `win.smb1_server` | 0 | high |
| `WIN-CFG-002` | Windows | `win.rdp_nla` | 1 | high |
| `WIN-CFG-003` | Windows | `win.uac_enable_lua` | 1 | high |
| `WIN-CFG-004` | Windows | `win.firewall_domain` | 1 | high |
| `WIN-CFG-005` | Windows | `win.firewall_standard` | 1 | high |
| `WIN-CFG-006` | Windows | `win.firewall_public` | 1 | high |

Limits you should know:
* SSH values come from the **files** (first value wins, `Include` followed, `Match` blocks ignored and noted). The running service is not queried. If any included file is unreadable by the agent account (for example a `0600` drop-in, or `sshd_config` on some RHEL systems), both SSH checks are *not evaluated*.
* A missing `SMB1` registry value is *not evaluated*: the default is "enabled" where the feature is installed, and Windows Server 2019-2025 does not install it.
* Windows firewall: a Group Policy value, when present, is used. Settings managed another way (MDM) may not appear.
* Existing agents get the collector on upgrade (it is on by default on Linux and Windows). Switch it off with `"configuration": {"enabled": false}` under `collectors`.
* The Windows collector has **not been run on a real Windows system**.

## Finding states (verification)

Only stored scan evidence sets the state.

| State | When |
|---|---|
| Failing | The newest observation still fails, and is less than 48 h old |
| Fixed (verified by a later scan) | Server: a later scan recorded **pass**. Docker / Kubernetes: the collector observed the same resource more than a minute after the last failure and did not report it |
| State not current | It failed and nothing newer has been seen for 48 h. A resource that disappears is **not** called fixed |
| Not evaluated by the latest scan | The latest server scan could not evaluate the check |
| Cannot be verified now | The later records could not be read |

"Verified" means *the collector no longer reports it*. It is as trustworthy as that collector. A container recreated under the same name counts as the same resource. The check summary table lower on the page counts every recorded failure, including ones since fixed (as before).

## Coverage and per-host status

Linux and Windows cards read `siem.host_config_checks` (migration 027). Per-host status also reads the scan receipts: the `inventory.config` event the processor stores in `siem.events` for every scan (last 30 days).

| Case | Shown |
|---|---|
| Results table unreadable | Cards *Unavailable* with the cause (table missing, no `SELECT`, wrong columns, other) and what to run. Hosts are listed from receipts only; none counts as assessed |
| Scan received, no result stored (more than 10 minutes) | *Not assessed: results missing*. Check the table, the writer's `INSERT` grant and the writer image |
| Nothing received | *Not assessed: no data* |
| Host | Listed unless a stored result newer than 48 h passed or failed at least one check: unsupported system, no scan, received but unreadable or not stored, stale, nothing evaluated |
| Results and receipts both unreadable, or no host list | No list; the page says why |

### Diagnosing "could not be read"
Run as a ClickHouse administrator:
```sql
EXISTS TABLE siem.host_config_checks;      -- 0: apply migration 027
DESCRIBE TABLE siem.host_config_checks;    -- compare with the migration file
SHOW GRANTS FOR siem_api;                  -- needs SELECT on the table (or on siem.*)
SHOW GRANTS FOR siem_writer;               -- needs INSERT on the table (or on siem.*)
```
`python -m siemcommon.migrate check` does **not** check the 027 tables on a hand-applied database, so *schema OK* does not rule this out. The writer drops rows while the table or its grant is missing; they come back only with the next agent scan.

## Remediation plan and labels

Each finding has five steps: confirm, assess, apply, prepare (backup, rollback), verify. Every line is labelled:
* **Verified product data** restates a stored record.
* **Official source** is a quotation from a retrieved page.
* **General guidance** is text written into KAVACH.
* **AI-generated suggestion** is in its own panel.

Commands: a read-only command appears when every name in it is safe to write. A **change** command appears only for a **server** whose operating system comes from the scan and which is **failing now**. Docker and Kubernetes get no change command: the platform does not know where the workload is defined. Kubernetes commands tell you to confirm the kubectl context. No platform ever receives another platform's command (tested).

Analysts can mark steps *reviewed* or *completed*, clear a mark, and rate AI suggestions. Marks are append-only (`siem.recommendation_actions`, migration 024, ids `cfg:` / `vuln:`) and audited (`remediation.step`, `remediation.feedback`). **A mark never verifies a system or changes a finding.** There is no approve-and-execute action for configuration findings.

No temporary mitigation is offered for configuration findings; for vulnerabilities see [guided-remediation.md](guided-remediation.md).

## Official sources

Off by default. Set `GUIDANCE_SOURCE_FETCH=true` on the **API**. Then **Retrieve official pages** on a finding fetches its pages. Nothing is fetched on its own.

* HTTPS only, allow-listed hosts only (`configcheck/retrieve.js`), every redirect re-checked, 2 MB and 15 s limits, HTML or text only, no cookies, credentials or query strings. Only the page address is sent. An advisory address contains the vulnerability id, so that site learns you looked it up.
* The page is reduced to plain text, treated as untrusted, and shown as quoted text. Nothing in it is followed or executed.
* A page **supports** a step only if the quoted wording registered for that check is found on it. Otherwise the page says *wording not found* and flags that guidance may have changed. Also flagged: a page whose text changed since an earlier retrieval, and a copy older than 30 days. A cached copy is reused for 7 days.
* Each source shows title, publisher, address, applicability, date stated on the page (or the server's Last-Modified header, labelled as possibly a build date; many pages state none) and retrieval date.
* Retrieval is audited (`guidance.sources`). Copies are kept 180 days in `siem.guidance_sources`.
* Finding the wording shows that the page says it. It does **not** prove the page applies to your version: check the applicability line.

`CTR-003`, `CTR-004` and `K8S-RBAC-004` have **no registered source**; their guidance is general. The 35 quotations in the other checks were found on the live pages on 2026-11-26.

| Publisher | Page | Applies to |
|---|---|---|
| Docker | [Running containers](https://docs.docker.com/engine/containers/run/) | Docker Engine (the page states no single version) |
| Docker | [Docker Engine security](https://docs.docker.com/engine/security/) | Docker Engine (the page states no single version) |
| Docker | [docker container run](https://docs.docker.com/reference/cli/docker/container/run/) | Docker CLI (current reference) |
| Docker | [Building best practices](https://docs.docker.com/build/building/best-practices/) | Docker Build (current) |
| Kubernetes | [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) | Current Kubernetes documentation; check your cluster version |
| Kubernetes | [Role Based Access Control Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) | Current Kubernetes documentation; check your cluster version |
| Kubernetes | [Resource Management for Pods and Containers](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/) | Current Kubernetes documentation; check your cluster version |
| Kubernetes | [Images](https://kubernetes.io/docs/concepts/containers/images/) | Current Kubernetes documentation; check your cluster version |
| The Linux Kernel documentation | [Documentation for /proc/sys/kernel/](https://docs.kernel.org/admin-guide/sysctl/kernel.html) | Latest upstream kernel; distribution kernels can differ |
| The Linux Kernel documentation | [Documentation for /proc/sys/fs/](https://docs.kernel.org/admin-guide/sysctl/fs.html) | Latest upstream kernel; distribution kernels can differ |
| The Linux Kernel documentation | [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html) | Latest upstream kernel; distribution kernels can differ |
| OpenBSD | [sshd_config(5)](https://man.openbsd.org/sshd_config) | Upstream OpenSSH; distribution packages can change defaults |
| Linux man-pages (man7.org) | [shadow(5)](https://man7.org/linux/man-pages/man5/shadow.5.html) | shadow-utils |
| Microsoft Learn | [Detect, enable, and disable SMBv1, SMBv2, and SMBv3 in Windows](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3) | Windows and Windows Server (see the page's applies-to list) |
| Microsoft Learn | [Enable Remote Desktop on your PC](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access) | Windows and Windows Server (see the page's applies-to list) |
| Microsoft Learn | [User Account Control settings and configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration) | Windows and Windows Server (see the page's applies-to list) |
| Microsoft Learn | [Manage Windows Firewall With the Command Line](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-with-command-line) | Windows and Windows Server (see the page's applies-to list) |

If outbound access is blocked (or the optional NetworkPolicies are applied, which allow no internet egress from the API), retrieval reports a failure; everything else works.

## AI suggestions (Ollama)

Settings of the **ai** service: `AI_ENABLED=true`, `OLLAMA_URL` (compose and Kubernetes default `http://ollama:11434`; Ollama on the Docker host: `http://host.docker.internal:11434`), `OLLAMA_MODEL=qwen2.5:3b`, `AI_TIMEOUT_S`. The model is never downloaded by KAVACH.

```
ollama list                                   # on the Ollama server: qwen2.5:3b must be listed
ollama pull qwen2.5:3b                        # if it is not (compose: scripts/pull-model.sh)
kubectl -n kavach exec deploy/ollama -- ollama list
kubectl -n kavach get configmap siem-config -o jsonpath='{.data.OLLAMA_URL} {.data.OLLAMA_MODEL}'
```

The panel on each finding shows *Model ready*, *Model missing*, *Model server offline*, *AI service unreachable* and so on; administrators also see the address and installed models. "Ready" does not prove an analysis will succeed. To test the real model: `python3 backend/services/ai/recommend_smoke.py --guidance remediation` where Ollama runs.

The model receives only the numbered evidence lines on the page and up to four quoted excerpts (redacted again by the AI service). It must reply with a fixed JSON structure with a plan phase per suggestion. A statement is removed if it cites no supplied line, has a link or command, names a version, host, address or large number not in this system's own evidence, claims exploitability, compromise, success or safety, or uses another platform's terms. Removed statements are listed. These are pattern checks, **not proof the rest is correct**. The model changes nothing. A saved answer is marked *out of date* when the evidence changes.

## Deploy
1. `db/clickhouse/migrations/027_config_assessment.sql` (replace `{{RETENTION_DAYS}}`), then `grants/config_assessment.grant.sql`. Needs 024 for step marks and AI history.
2. New **backend** image (ingest and processor first or together, then writer: an old ingest rejects the new event type, an old processor cannot handle it), then **ai**, **api**, **ui**.
3. Upgrade agents to **1.5.0** last. Docker and Kubernetes need no collector change.
4. Optional: `GUIDANCE_SOURCE_FETCH=true`.

Rollback: `db/clickhouse/rollback/027_config_assessment.down.sql`.

## Tests
```
python3 -m pytest -q -p no:anyio backend/tests/test_server_checks.py backend/tests/test_guidance_llm.py
cd backend/api && node --test test/configcheck.test.cjs test/revamp.test.cjs
cd frontend && node --test test/config.test.cjs
```
