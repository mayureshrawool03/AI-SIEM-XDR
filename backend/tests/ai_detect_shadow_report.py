#!/usr/bin/env python3
"""Shadow-mode evaluation report from the LIVE stack. Run it after the detector has been in shadow mode on real data for a meaningful period (weeks, not hours).
NOT RUN by the author of this change (no live stack or model was available): the first real run is the first real evaluation.

    python3 backend/tests/ai_detect_shadow_report.py [--days 30] [--out report.md] [--min-reviewed 50 --min-precision 0.7 --min-agreement 0.6]

Reads GET /api/ai/detect/metrics and /api/ai/runtime as the analyst user from .env. The --min-* options are acceptance CRITERIA YOU SET (this script has no opinion on
the right numbers); the report only says whether the data meets them, and never declares production readiness. What it cannot measure from the API is listed in the report."""
import argparse
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
def password():
    """ANALYST_PASSWORD from the environment, else from .env (read only here, never printed)."""
    if os.environ.get("ANALYST_PASSWORD"):
        return os.environ["ANALYST_PASSWORD"]
    env = dict(l.split("=", 1) for l in open(os.path.join(ROOT, ".env")).read().splitlines() if "=" in l and not l.startswith("#"))
    return env["ANALYST_PASSWORD"]


ap = argparse.ArgumentParser()
ap.add_argument("--days", type=int, default=30)
ap.add_argument("--out")
ap.add_argument("--base", default="http://127.0.0.1:8480/api")
ap.add_argument("--min-reviewed", type=int)
ap.add_argument("--min-precision", type=float, help="lower bound of the 95%% interval must reach this")
ap.add_argument("--min-agreement", type=float, help="share of high-severity rule alerts the AI also flagged when it scanned them")
a = ap.parse_args()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(m, p, b=None):
    r = urllib.request.Request(a.base + p, data=json.dumps(b).encode() if b is not None else None, method=m, headers={"Content-Type": "application/json", "X-Requested-With": "siem-ui"})
    try:
        x = op.open(r, timeout=60)
        return x.status, json.load(x)
    except urllib.error.HTTPError as e:
        return e.code, {}


assert call("POST", "/auth/login", {"username": "analyst", "password": password()})[0] == 200
c1, m = call("GET", "/ai/detect/metrics?days=%d" % a.days)
c2, rt = call("GET", "/ai/runtime")
if c1 != 200:
    sys.exit("metrics endpoint failed (%s)" % c1)
d = rt.get("detect") or {}
pr, fnd, rc, pol, aia = m["precision"], m["findings"], m["rules_comparison"], m["alert_policy"], m["ai_alerts"]
pct = lambda x: "n/a" if x is None else "%.0f%%" % (100 * x)
scans = {s["outcome"]: s for s in m["scans"]}
tot_scans = sum(s["n"] for s in m["scans"]) or 1
dec = {}
for r in pol["decisions"]:
    dec[r["decision"]] = dec.get(r["decision"], 0) + r["n"]
L = []
w = L.append
w("# AI detection: shadow-mode evaluation report\n")
w("Generated %s from the live API. Period: last %d days. Detector mode: **%s**. Model: %s.\n" % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), a.days, d.get("mode", "?"), (rt.get("configured_model") or "?")))
w("> Measured on this installation's own data. It is evidence about THIS environment for THIS period, not a general claim, and not a statement of production readiness.\n")
w("## 1. Volume\n- windows analysed: %d (below threshold %d, model said suspicious %d, benign %d, insufficient evidence %d, invalid reply %d, model error %d, backoff %d)\n- findings: %d, reviewed %d, still to review %d, needs info %d (review coverage %s)\n" % (
    tot_scans, *[scans.get(k, {}).get("n", 0) for k in ("below_threshold", "suspicious", "benign_likely", "insufficient_evidence", "invalid_response", "model_error", "backoff")][:1],
    *[scans.get(k, {}).get("n", 0) for k in ("suspicious", "benign_likely", "insufficient_evidence", "invalid_response", "model_error", "backoff")],
    fnd["total"], fnd["reviewed"], fnd["pending"], fnd["needs_info"], pct(fnd["review_coverage"])))
w("## 2. False positives (analyst verdicts)\n- precision of reviewed findings: **%s** (%d true, %d false); 95%% interval %s\n- by risk band: %s\n- AI-only findings (no rule alert in the window) precision: %s\n- AI alerts triaged by analysts: %d total; triage precision proxy %s (engaged %d, false positive %d)\n- caveat: %s\n" % (
    pct(pr["precision"]), pr["tp"], pr["fp"], "n/a (no reviews)" if not pr["ci95"] else "%s to %s" % (pct(pr["ci95"][0]), pct(pr["ci95"][1])),
    "; ".join("%s %s (n=%d)" % (k, pct(v["precision"]), v["tp"] + v["fp"]) for k, v in m["by_band"].items()) or "none",
    pct(m["rule_overlap"]["ai_only_precision"]["precision"]), aia["total"], pct(aia["triage_precision"]["precision"]), aia["triage_precision"]["tp"], aia["triage_precision"]["fp"], pr["note"]))
w("## 3. Missed detections (versus the rules; NOT true recall)\n- high-severity rule alerts: %d: flagged by an AI finding %d, scanned but no finding %d, never scanned %d\n- agreement when the AI scanned the activity: **%s**\n- outcomes where the AI looked and did not flag: %s\n- %s\n" % (
    rc["rule_high_alerts"], rc["flagged_by_ai_finding"], rc["scanned_no_finding"], rc["not_scanned"], pct(rc["agreement_when_scanned"]), json.dumps(rc["scanned_outcomes"]), rc["note"]))
w("## 4. Alert policy (what alerts mode would do / did)\n- decisions: %s\n- %s\n" % (json.dumps(dec), pol["note"]))
w("## 5. Latency and resource use\n- model latency (p50 / p95): %s ms / %s ms; average per scanned window by outcome: %s\n- model calls this process: %s; invalid replies %s; model errors %s; unanalysed windows %s; consecutive model errors now %s\n- queue: %s\n- **not measured here:** CPU and memory of ai/ClickHouse/Ollama. Measure with `docker stats` or `kubectl top pod -n siem` and the ClickHouse query log during the same period.\n" % (
    (rt.get("runtime") or {}).get("p50_ms"), (rt.get("runtime") or {}).get("p95_ms"), json.dumps({k: v["avg_ms"] for k, v in scans.items() if v["avg_ms"]}), d.get("model_calls"), d.get("invalid_response"), d.get("model_error"),
    d.get("unanalysed_windows"), d.get("consecutive_model_errors"), json.dumps(rt.get("queue"))))
cold = sum(s["cold_start"] for s in m["scans"])
w("## 6. Known blind spots in this data\n- windows with too little history to judge (cold start): %d of %d (%s)\n- windows the model could not analyse (error, invalid reply, backoff): %s\n- per-host analysis only: an attack spread thinly over many hosts is not correlated\n- AI alerts carry no compliance tags, so compliance views do not include them\n- the detector reads recorded events only: anything not logged or not decoded is invisible to it\n- attacks that neither the rules nor the AI flagged cannot appear in this report: use seeded attack tests (purple team / atomic tests) to measure true recall\n" % (
    cold, tot_scans, pct(cold / float(tot_scans)), sum(scans.get(k, {}).get("n", 0) for k in ("model_error", "invalid_response", "backoff"))))
w("## 7. Acceptance criteria you set\n")
crit = []
if a.min_reviewed is not None:
    crit.append(("reviewed findings >= %d" % a.min_reviewed, fnd["reviewed"] >= a.min_reviewed, "reviewed = %d" % fnd["reviewed"]))
if a.min_precision is not None:
    lo = (pr["ci95"] or [None])[0]
    crit.append(("precision interval lower bound >= %s" % pct(a.min_precision), lo is not None and lo >= a.min_precision, "lower bound = %s" % pct(lo)))
if a.min_agreement is not None:
    ag = rc["agreement_when_scanned"]
    crit.append(("agreement with high-severity rule alerts >= %s" % pct(a.min_agreement), ag is not None and ag >= a.min_agreement, "agreement = %s" % pct(ag)))
w("\n".join("- %s: **%s** (%s)" % (n, "met" if ok else "NOT met", why) for n, ok, why in crit) if crit else "No criteria were given (--min-reviewed, --min-precision, --min-agreement). Decide them first; this report will not pick them for you.")
w("\nMeeting criteria is necessary, not sufficient: also review the blind spots above, the seeded-attack results, and the rollback plan before changing the rollout switches.\n")
text = "\n".join(L)
print(text)
if a.out:
    open(a.out, "w").write(text)
