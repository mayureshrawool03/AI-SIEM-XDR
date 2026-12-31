"""Checks the Recommendations AI path against the REAL configured model, with made-up evidence only (no platform data is read or sent, nothing is stored).

Run inside the AI pod after deploying the new image:
    kubectl -n kavach exec deploy/ai -- python3 /srv/ai/recommend_smoke.py
It uses the pod's own settings (OLLAMA_URL, OLLAMA_MODEL, AI_NUM_CTX, AI_TIMEOUT_S ...) and prints the model, how long it took, which statements were kept and which
were removed by the evidence checks, and why. Options: --raw also prints the model's unfiltered reply; --runs N repeats the call."""
import argparse
import json
import sys
import time

import guidance_llm
import recommend_llm
from aiclient import OllamaClient, OllamaError
from aiconfig import load_config

# made-up test evidence: documentation address ranges and invented names, in the same shape the API sends (src/recommend/aievidence.js)
EVIDENCE = {
    "category": "Credential access", "title": "Repeated credential-access alerts on test-web-01", "severity": "high", "severity_basis": "Highest alert level in the group is 10 (high).",
    "confidence": "medium", "time_range": "Selected range: last 7d", "first_seen": "2026-01-10T09:00:00.000Z", "last_seen": "2026-01-10T10:00:00.000Z",
    "issue": "24 alerts mapped to the MITRE ATT&CK credential access tactic were raised on this host.",
    "entities": {"known_hosts": ["test-web-01"], "potential_hosts": ["test-db-01"], "users": ["testuser"], "source_addresses": ["198.51.100.23"], "services": ["Process sshd"], "other_assets": []},
    "not_established": ["That any password was guessed or any sign-in by an attacker succeeded."],
    "unknown": ["Application and service dependencies are not collected."],
    "evidence": [{"ref": "E1", "text": "Recorded: 24 credential-access alerts on test-web-01 between the first and latest time shown."},
                 {"ref": "E2", "text": "alert: sshd: multiple authentication failures for testuser from 198.51.100.23 (level 10 on test-web-01)"},
                 {"ref": "E3", "text": "Known host test-web-01: 24 credential-access alerts"},
                 {"ref": "E4", "text": "Possibly connected host test-db-01: The account testuser was also active here (2 records)"}],
}


GUIDANCE_EVIDENCE = {
    "configuration": {"subject": "Linux server configuration finding LNX-SSH-002", "evidence": [{"ref": "E1", "text": "Latest failed evidence: sshd.permitrootlogin: observed yes on test-web-01"}, {"ref": "E2", "text": "Current state: Failing"},
                      {"ref": "E3", "text": "Setting, observed and expected: sshd PermitRootLogin: observed yes; expected no or prohibit-password"}], "not_known": ["What depends on this server is not collected."]},
    "remediation": {"subject": "Vulnerability CVE-0000-0000 in test-package (made-up)", "evidence": [{"ref": "E1", "text": "Component and installed version: test-package 1.2.0-1"}, {"ref": "E2", "text": "Fixed version listed by the feed: 1.2.0-4"},
                    {"ref": "E3", "text": "Affected host: test-web-01"}, {"ref": "E4", "text": "Exposure evidence: no listening process has the same name as the package; this does not show that it is unused"}], "not_known": ["Application dependencies are not collected."]},
    "integrity": {"subject": "File change on test-web-01: /etc/ssh/sshd_config (made-up)", "evidence": [{"ref": "E1", "text": "Observed: permissions 0600 -> 0666"}, {"ref": "E2", "text": "Comparison with baseline: differs from baseline"},
                  {"ref": "E3", "text": "Attribution: only the file owner is known"}, {"ref": "E4", "text": "Review recorded: not reviewed"}], "not_known": ["File contents are not collected."]},
}


def main():
    ap = argparse.ArgumentParser(description="Test the Recommendations AI path against the configured model with made-up evidence.")
    ap.add_argument("--raw", action="store_true", help="also print the unfiltered model reply")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--guidance", choices=guidance_llm.KINDS, help="test the guided-remediation or file-change explanation instead of the recommendation analysis")
    a = ap.parse_args()
    cfg = load_config()
    print("settings: url=%s model=%s num_ctx=%s num_predict=%s num_thread=%s timeout=%ss" % (cfg.base_url, cfg.model, cfg.num_ctx, cfg.num_predict, cfg.num_thread or "(Ollama chooses)", cfg.timeout_s))
    if not cfg.enabled:
        print("AI is not enabled here: %s" % cfg.reason)
        return 2
    client = OllamaClient(cfg)
    health = client.health()
    if not health.get("reachable") or not health["model"].get("present"):
        if health.get("reachable"):
            print("MODEL MISSING: the server answers, but %s is not installed. Installed: %s\nDownload it on the model server: ollama pull %s" % (cfg.model, ", ".join(health.get("models", [])) or "none", cfg.model))
        else:
            print("%s: %s (url %s)" % ("REQUEST FAILED" if health.get("status") else "SERVER OFFLINE", health.get("error"), cfg.base_url))
        return 2
    m = health["model"]
    print("model found: digest=%s size=%s %s" % (str(m.get("digest", ""))[:12], m.get("parameter_size"), m.get("quantization")))
    rules = guidance_llm if a.guidance else recommend_llm
    evidence = GUIDANCE_EVIDENCE[a.guidance] if a.guidance else EVIDENCE
    system = guidance_llm.SYSTEM_PROMPTS[a.guidance] if a.guidance else recommend_llm.SYSTEM_PROMPT
    text = json.dumps(evidence, separators=(",", ":"))
    refs = {l["ref"] for l in evidence["evidence"]}
    usable = 0
    for n in range(1, a.runs + 1):
        t0 = time.time()
        try:
            reply = client.chat(text, system, rules.JSON_SCHEMA, rules.user_message(text))
        except OllamaError as e:
            print("run %d: FAILED after %.0fs (%s): %s" % (n, time.time() - t0, e.kind, e))
            continue
        out = rules.validate(reply["content"], refs, text, cfg.max_response_chars)
        print("\nrun %d: %.0fs, prompt tokens %s, output tokens %s -> %s" % (n, time.time() - t0, reply.get("prompt_tokens"), reply.get("output_tokens"), "USABLE" if out["ok"] else "NOT USABLE: " + "; ".join(out["errors"])))
        if a.raw:
            print("--- unfiltered reply (do not trust it) ---\n%s\n---" % reply["content"])
        if out["ok"]:
            usable += 1
            v = out["value"]
            print("summary: %s" % (v.get("summary") or v.get("explanation") or "(removed or empty)"))
            for key in ("hypotheses", "potential_impact", "steps"):
                for x in v.get(key, []):
                    print("  kept %s [%s] %s" % (key, ",".join(x["refs"]), x["text"]))
            for x in v.get("checks", []) + v.get("missing_context", []):
                print("  kept: %s" % x)
            print("unsure: %s" % (v.get("uncertainty") or "(removed or empty)"))
        for d in out["dropped"]:
            print("  removed -> %s" % d)
    print("\n%d of %d run(s) usable" % (usable, a.runs))
    return 0 if usable else 1


if __name__ == "__main__":
    sys.exit(main())
