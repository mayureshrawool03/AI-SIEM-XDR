# Guided vulnerability remediation

Open a finding (Vulnerabilities, the **Guide** link or the finding drawer; also from OWASP evidence). Address: `#/remediation?id=<finding id>`. KAVACH does not patch, configure or run anything.

## What is on the page, and where it comes from
- **Verified product data** (numbered E1, E2 …): each line restates a stored record: finding, feed severity and CVSS ("no score recorded" instead of 0), installed and fixed version, the package manager that reported it, the latest inventory check, listening processes, criticality, environment, other findings for the package or CVE. What is missing is listed under *Uncertain or missing*.
- **Steps** in order: validate; assess exposure and impact; patch or safe configuration change; prerequisites, impact and rollback; verify. Each line is labelled **Verified product data**, **Official source** or **General guidance**. Analysts can mark each step reviewed or completed and rate AI suggestions; **a mark verifies nothing**. Configuration findings work the same way: [configuration-assessment.md](configuration-assessment.md). Prerequisite, impact and rollback text is general: the platform does not know your dependencies.
- **Patch version:** only the feed's fixed version. When none is listed the page says so.
- **Commands:** standard syntax for dpkg, rpm, apk, pip or npm, only when the inventory says which one installed the package, the host's recorded operating system matches that package manager (dpkg: Ubuntu or Debian; rpm: RHEL family, not SUSE; apk: Alpine) and the name is safe to write. An **upgrade** command also needs a current inventory (under 24 h) that confirms the installed version, and a listed fixed version that is safe to write; a command that only shows the offered version comes first. An upgrade installs what your repositories offer: it does not force the listed version. They are *not from the advisory*, are never run by KAVACH, and none is shown for container images or operating-system pseudo-packages. Review before use.
- **Exposure:** a match between a listening process **name** and the package name. No match does not mean unused or unreachable.
- **Temporary mitigations:** only from an authoritative source. None is stored for vulnerabilities, so the page says so and suggests none (the earlier generic list was removed).
- **Official sources:** the finding's own advisory links on allow-listed sites can be retrieved ([rules and setting](configuration-assessment.md#official-sources)). A retrieved page supports the patch step only if it contains the feed's exact fixed version; otherwise the page shows a conflict. Feed records that name different fixed versions for one distribution release are also shown as a conflict.
- **References:** only `https` links stored with the finding or its advisory. A publisher is called authoritative only for known advisory domains. No link is built from a CVE id, and link contents are not checked.
- **Blast radius:** known = hosts with an open finding for this CVE; possible = connections and services seen in stored data (estimate).
- **Verification** is a later scan that no longer detects the finding. A manual status is not verification.

Changing a status (also from the finding drawer) opens a review dialog; the API refuses an unconfirmed change, needs a note for accepted risk, and writes `finding.status` with before and after to the audit log. (The dialog also asks for a note when marking resolved.)

## From Recommendations
A vulnerability recommendation (one per package) now lists **the findings behind it**: one row per host and vulnerability with installed and fixed version (blank when the feed lists none), severity, known-exploited flag, exposure and last detection. **Analyse** opens this guided workspace for that finding inside the recommendation; the same page is at `#/remediation?id=…`. The list can be filtered by vulnerability (CVE, partial match) and by **exposure**, and sorted by exposure.
**Exposure** is a name match between a listening process and the package on that host, from the latest snapshot (24 h): *listening*, *no listener with that name*, or *unknown* (no snapshot, unreadable, or an image). It never changes severity, and it is never read as "not exposed".
Vendor advisory pages on `nginx.org`, `httpd.apache.org`, `www.openssl.org`, `errata.almalinux.org` and `www.suse.com` can be retrieved when a finding's own stored link points to them (plus the earlier distribution and documentation hosts). Pages that need JavaScript (NVD, cve.org) are not on the list: they return no readable text.

## AI-generated suggestions (optional)
Model: the project's local Ollama, `qwen2.5:3b` by default (`OLLAMA_MODEL`, `OLLAMA_URL` on the **ai** service). The panel first checks the server: ready, offline, model missing, check failed, AI service unreachable, token refused, old image, or turned off. "Ready" means reachable with the model installed; it does not prove an analysis will succeed. Everything else on the page works in every state.

The model gets only the numbered evidence lines. It also gets up to four quoted excerpts from retrieved official pages. Its reply is shown separately as **AI-generated suggestion**, grouped by plan step (confirm, assess, apply, prepare, verify), with the evidence and excerpts it was given, uncertainty and missing context. Claims of exploitability or compromise are removed too. Removed before display: uncited steps; versions, CVEs, hosts or numbers not in the evidence; links; commands; claims that something was done or that the system is safe or compromised. These checks are pattern-based and can miss things, or remove harmless text. Results are kept in `siem.recommendation_actions` (migration 024, ids `vuln:<id>`) and marked out of date when the evidence changes; without that table the answer is shown but not saved. Requires permission `ai`; audit action `remediation.ai`.

## Run and check the model
```bash
# on the machine that runs Ollama
ollama list                      # qwen2.5:3b must be listed; "ollama pull qwen2.5:3b" if not
ollama serve                     # if it is not already running as a service
```
Compose: set `OLLAMA_URL` (`http://host.docker.internal:11434` for Ollama on the Docker host, or `http://ollama:11434` with `--profile ai`) and `OLLAMA_MODEL=qwen2.5:3b` in `.env`, then `docker compose up -d --build ai api ui`.
Kubernetes (made-up evidence only, nothing stored):
```bash
kubectl -n kavach exec deploy/ai -- python3 /srv/ai/recommend_smoke.py --guidance remediation --raw
kubectl -n kavach exec deploy/ai -- python3 /srv/ai/recommend_smoke.py --guidance integrity --raw
```
More troubleshooting: README, *When AI analysis does not work*.
