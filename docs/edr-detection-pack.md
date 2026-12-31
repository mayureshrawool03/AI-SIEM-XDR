# Linux EDR detection pack (Phase 3d)

Status 2026-11-27: **built and tested on synthetic data only; not deployed; no rule is enabled.** `backend/rulepacks/kavach-edr-linux.json` is an import file with 29 deterministic rules for the `process` and `network.connection` events that the agent's auditd reader (Phase 3b) produces.

## What it is, and is not
* A **file you import**, not code that ships in an image: **Rules & Decoders > Import…**. Every rule arrives as a **draft**; nothing runs until an admin enables it (**Enable** asks for confirmation and validates again). Importing, saving and AI drafts never activate anything. This is the existing lifecycle of custom rules ([detection-rules.md](detection-rules.md)); the pack adds no engine.
* **Detection only.** No rule runs a command or a response action. No model is involved: a rule is a plain condition over stored events, so the same event always gives the same answer, and the alert's *Why this rule matched* shows the values that decided it.
* Every rule has an ATT&CK technique (checked against the bundled map), a description that says where it can be wrong, a recommendation that tells the analyst what to look at (never to run something) and the group `kavach-edr-pack` plus its own `edr-lin-NNN`.
* Rule ids inside the file are fixed, so importing the file twice **skips** the rules that exist instead of duplicating them. To pick up a newer pack with `replace`, existing rules get a new *version* that stays pending until you activate it.

## The rules
| # | Rule | Level | ATT&CK | Looks at |
|---|---|---|---|---|
| 001 | Shell opens a network socket through /dev/tcp | 12 high | T1059.004 | process starts |
| 002 | Netcat started with a command to run | 12 high | T1059.004 | process starts |
| 003 | socat started with an exec or shell address | 12 high | T1059.004 | process starts |
| 004 | Scripting language starts a socket shell | 12 high | T1059.006, T1059.004 | process starts |
| 005 | Download piped into a shell | 11 high | T1105, T1059.004 | process starts |
| 006 | Decoded text piped into a shell | 11 high | T1140, T1027 | process starts |
| 007 | Program started from a temporary or shared-memory directory | 9 medium | T1036.005 | process starts |
| 008 | Download tool writes to a temporary directory | 7 medium | T1105 | process starts |
| 009 | Shell history disabled or cleared | 9 medium | T1070.003 | process starts |
| 010 | System log or history file deleted or emptied | 10 high | T1070 | process starts |
| 011 | Audit or logging turned off | 13 critical | T1562.001 | process starts |
| 012 | Security or logging service stopped | 11 high | T1562.001 | process starts |
| 013 | Local account created | 8 medium | T1136.001 | process starts |
| 014 | User added to a privileged group or given root's id | 10 high | T1098, T1136.001 | process starts |
| 015 | SSH authorized key added from the command line | 9 medium | T1098.004 | process starts |
| 016 | Setuid or setgid bit set | 9 medium | T1548.001 | process starts |
| 017 | Password file read with a general tool | 10 high | T1003.008 | process starts |
| 018 | Many reconnaissance commands in a short time by a logged-in user | 5 low | T1033, T1082, T1016 | process starts (alerts at 8 in 120s per asset_id, login_user) |
| 019 | Web server account started a shell | 12 high | T1505.003, T1190, T1059.004 | process starts |
| 020 | Scanning or password-guessing tool started | 9 medium | T1046, T1110 | process starts |
| 021 | Tunnelling tool started | 10 high | T1572 | process starts |
| 022 | Cryptocurrency miner command line | 11 high | T1496 | process starts |
| 023 | nsenter entering the host's namespaces | 11 high | T1611 | process starts |
| 024 | Kernel module loaded by a logged-in user | 9 medium | T1547.006 | process starts |
| 025 | Dynamic linker preload set | 11 high | T1574.006 | process starts |
| 026 | Shell made an outbound connection | 11 high | T1059.004, T1071 | connections |
| 027 | Program in a temporary directory made an outbound connection | 10 high | T1071, T1105 | connections |
| 028 | Outbound connection to a common mining-pool or backdoor port | 7 medium | T1571, T1496 | connections |
| 029 | Privileged container started with the host mounted | 11 high | T1611 | process starts |

Levels follow the console's bands: low 1-6, medium 7-9, high 10-12, critical 13-15. Rules marked low are indicators that help **together with other alerts**; they are written to be quiet enough to enable, not to be actioned alone.

## Only what auditd can tell
auditd reports the program (`name`, `exe`), the command line, the user, the login user (`auid`), the working directory and the **parent pid**, and for connections the destination and the program. It does **not** report the parent's name or command line, a file hash or a process GUID. The pack therefore uses none of those (a test enforces it: a rule that tested `parent_name` would never match on an auditd-only host and would look as if it worked).

Consequences, stated plainly:
* "Web server starts a shell" is detected by the **account** that runs the shell (www-data, apache, nginx ...), not by the parent process.
* Detections that need the **parent chain or a sequence** (shell, then download, then outbound connection) belong in a **correlation rule** (Phase 2) or the process tree page ([process-tree.md](process-tree.md)); this pack does not fake them.
* Sysmon-for-Linux or osquery can later supply parent and hash fields; rules using them would be a second pack.

## Reading a command line
The agent redacts secrets before sending and the processor redacts again. A rule that looks for a password in a command line will not find it; that is intended. Rules look at program names, options and paths.

## Tested, and what that does and does not show
* `backend/tests/test_edr_pack.py` (15 tests): every rule compiles without errors or warnings against the real validator and the ATT&CK map; the whole pack passes the console's validator; every rule uses only auditd-supplied fields; every process rule looks at starts only; every regular expression is quick on hostile input. **29 rules, each with synthetic positive cases and near-miss cases.** Each case is an audit record in the documented format that goes through the **real** agent reader, schema and processor and the stored event row into the real rule engine, and **exactly the expected rules fire**. A corpus of 50 ordinary commands and connections raises one alert only: appending your *own* key to `authorized_keys` through a shell (rule 015, which says so).
* Mutation check: 16 deliberate changes to the rule file (a dropped condition, a loosened pattern, a removed exclusion, a changed threshold) were each caught by the tests; two survivors were found, one test was added and one dead condition was removed.
* `backend/tests/edr_pack_live.py` (18 checks, scratch ClickHouse only, real API and rule-engine code): dry run stores nothing; import creates 29 **drafts**, none active; a second import skips all; each rule previewed **on stored events** finds exactly its own cases; enabling needs `confirm`, enables one rule and leaves the rest drafts.
* **Not verified:** real auditd records from a real host; **false-positive rate on your fleet** (the unit corpus is a sample of ordinary commands that I chose, not data); alert volume; the effect of enabling rules on processor load (every enabled rule is tested on every event of its family; measure with the preview first). The test strings are inert text; nothing was executed.

## Rolling it out (recommended)
1. Prerequisites: Phase 3a server pieces deployed, agent 1.6.0 with the auditd collector on at least a few hosts ([agent-auditd.md](agent-auditd.md)), `kavach_exec` and `kavach_net` rules loaded on those hosts.
2. **Import** the file. Open each rule and use **Test on stored events** over 24 hours or more. A rule that matches a lot is a candidate for a **suppression** for the known-good user, host or program (suppressions also work for custom rules), or for an exclusion in a copy of the rule.
3. **Enable the high-confidence rules first** (reverse shell, miner command line, audit turned off, web account shell), then the medium ones as their preview shows quiet. Leave the low-confidence ones (008, 018, 028) until the others are calm.
4. Watch the alert list and the process tree for a week before widening.

## Known noise (also in each rule's description)
005 download piped into a shell is how many installers work; 007 build and CI tools run from /tmp; 008 package and build scripts download into /tmp; 013 and 024 count only a login session, so provisioning tools are not counted, but a human admin doing the same is; 015 cannot tell your own key from an attacker's; 016 setgid on shared directories; 018 monitoring scripts; 019 applications that call a shell for mail or image tools (a `sendmail` exclusion is built in, add yours); 023 platform administrators; 028 several products use those ports.

## Limits of the engine the pack runs on
Threshold state (rule 018) is in processor memory (lost on restart, not shared between replicas). A custom rule reads at most 4,000 characters of a value and the stored `data` is cut at 8,000. Rules apply from the moment they are enabled: **no retroactive alerts**. MITRE coverage reports do not yet count custom rules, so the ATT&CK page will not show this pack; the technique ids appear on the alerts and in the rule list.

## Tests
```
python3 -m pytest -q backend/tests/test_edr_pack.py
cd backend/api && node --test test/rules.test.cjs
EDR_PACK_LIVE=scratch CLICKHOUSE_URL=http://127.0.0.1:19123 ADMIN_PASSWORD=... PYTHONPATH=backend/services/common:backend/services/processor python3 backend/tests/edr_pack_live.py   # scratch only
```
