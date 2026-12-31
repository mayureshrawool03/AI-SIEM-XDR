"""Runs the processor's rules_cli.py in a short-lived subprocess for the console's validate / preview requests (docs/detection-rules.md).

Why here: the ai service is already the API's internal Python helper (same service token, same network), so no new service is needed. This path never touches Ollama.
Why a subprocess: a rule under test is untrusted. A pattern that runs for ever costs only that process, which is killed at the time limit, and the child gets no secrets in its environment."""
import json
import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.environ.get("RULES_CLI") or next((p for p in ("/srv/processor/rules_cli.py", os.path.join(HERE, "..", "processor", "rules_cli.py")) if os.path.isfile(p)), "/srv/processor/rules_cli.py")
TIMEOUT_S = max(5, min(int(os.environ.get("RULES_ENGINE_TIMEOUT_S", "45") or 45), 120))
MAX_BODY = 24 * 1024 * 1024
PASS_ENV = ("PATH", "PYTHONPATH", "WAZUH_RULESET_DIR", "MITRE_MAP", "ALERT_MIN_LEVEL", "LANG", "LC_ALL")
_slots = threading.BoundedSemaphore(2)


def run(body):
    """-> (http status, answer)"""
    if len(body) > MAX_BODY:
        return 413, {"error": "the request is too large: preview a shorter time range"}
    if not os.path.isfile(CLI):
        return 503, {"error": "the rule engine is not in this image (services/processor is missing): rebuild the ai image"}
    if not _slots.acquire(timeout=10):
        return 429, {"error": "other rule checks are running: try again in a moment"}
    try:
        env = {k: os.environ[k] for k in PASS_ENV if k in os.environ}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p = subprocess.run([sys.executable, CLI], input=body, capture_output=True, timeout=TIMEOUT_S, env=env, cwd=os.path.dirname(CLI))
    except subprocess.TimeoutExpired:
        return 422, {"error": "the rule did not finish within %d seconds and was stopped. A regular expression that backtracks heavily is the usual cause: simplify it, or preview a shorter time range." % TIMEOUT_S, "code": "rule_timeout"}
    finally:
        _slots.release()
    if p.returncode != 0:
        return 500, {"error": "the rule engine stopped unexpectedly"}
    try:
        out = json.loads(p.stdout.decode("utf-8", "replace"))
    except ValueError:
        return 500, {"error": "the rule engine returned an unreadable answer"}
    return (422 if "error" in out else 200), out
