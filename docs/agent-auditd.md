# Agent auditd reader (agent 1.6.0, Phase 3b)

The agent reads the Linux audit log and reports process starts and outbound connections as `process` and `network.connection` events (see `docs/process-telemetry.md`).
It **only reads** `/var/log/audit/audit.log`. It installs nothing, loads no audit rules and changes no host setting. You deploy the rules with your own configuration management.

> **UNVERIFIED against real hosts.** The parser was written from the documented formats (auditd(8), audit.log(5)). The tests use hand-written records, not output from a real machine.
> Before relying on it, run the self-test below on a lab host of each distribution you run.

## Turning it on
Off by default. Enable with the profile `backend/agent/profiles/edr-linux.json` (or `collectors.auditd.enabled: true`), after installing `backend/agent/auditd/kavach-edr.rules`
(keys `kavach_exec`, `kavach_net`). A profile cannot change the log path. The agent must run as root to read the log.

## Verify on a real host (no enrollment, sends nothing)
    python3 siem_agent.py --auditd-dump /var/log/audit/audit.log --limit 50 [--auditd-keys kavach_exec,kavach_net]
It prints the JSON events the agent would send and, on stderr, how many lines were read, reported and skipped (and why). If the counts look wrong, do not enable the collector.

## What is reported
* exec (execve/execveat, x86_64, aarch64, i386): pid, ppid, exe, name, command line (secrets redacted on the host, cut at 4096), cwd, uid, user, login uid/user, tty, session.
* connect (x86_64, aarch64): outbound IPv4/IPv6 destination address and port. Failed connects are dropped unless `include_failed_connects`; `EINPROGRESS` counts as an attempt.
* exit: only with `include_exit`.
* Event time is the audit record's time, not the read time. Event ids are stable, so a re-read is collapsed by the server.
* Reads start at the end of the log (no history replay) unless `from_beginning`. Rotation, truncation and partial lines are handled. If the reader falls more than `max_lag_mb` behind it skips to the end and **reports the skipped bytes** in its sensor health.
* The heartbeat carries `sensors.auditd` (state, last read, lag, counters of what was skipped and why).

## Limits (by design or unknown)
* Connect only, outbound only. **No protocol** (an audit connect record does not say TCP/UDP) and **no local port**. i386 connect is not supported.
* No synthetic process GUIDs and no parent name; the process tree (3c) is built from pid/ppid/time, so pid reuse is a known ambiguity.
* The agent's own connections and its helper commands are not reported (`skip_self`), to avoid a feedback loop.
* Volume depends on your rules: execve and connect rules can be very busy. Use the exclusions and keep keys narrow. Fleet-scale volume and cost are **unmeasured**.
* Not run on a real host, not run on Python 2.7 (no interpreter here; a static guard checks for Python-3-only syntax).

## Measured here (synthetic log, one core, Apple laptop, Python 3.14 — `backend/tests/auditd_bench.py`)
Parse + convert about 36,000 events/s; the full reader cycle about 26,000 events/s (peak 324 MB RSS for a 120,000-event batch in one cycle; the per-cycle limit `max_events_per_cycle` bounds this in practice).
These numbers describe the synthetic shape only.

## Rollout
Server first (migration 032/033, backend image, api, frontend), then agents — an old ingest rejects the new families. Agent 1.6.0 packages must be built and signed with your own key.
