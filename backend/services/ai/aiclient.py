"""Ollama client with the failure isolation the platform needs: bounded concurrency, per-request timeout, bounded retry, a circuit breaker,
size limits on the reply, and health/model checks. It never pulls or changes a model, never calls management endpoints (pull, delete, create,
copy), and sends only what the caller gives it."""
import json
import threading
import time

import requests

from siemcommon.redact import redact_text

from aiprompt import SYSTEM_PROMPT, user_message
from aischema import JSON_SCHEMA


class OllamaError(Exception):
    def __init__(self, kind, msg, status=None):
        Exception.__init__(self, msg)
        self.kind = kind     # unavailable | timeout | model_missing | bad_response | circuit_open | too_large
        self.status = status     # the HTTP status when the server answered; None when no answer arrived


def server_reason(r):
    """What the model server said about a refused request (its "error" text, else the start of the body): one line, secrets redacted, bounded."""
    try:
        text = r.json().get("error") or ""
    except Exception:
        text = ""
    return redact_text(" ".join(str(text or getattr(r, "text", "") or "").split())[:200])[0]


def model_options(num_thread, **options):
    """Ollama request options. num_thread is sent only when set; every caller must send the same value, or Ollama may reload the model between calls."""
    if num_thread:
        options["num_thread"] = num_thread
    return options


class OllamaClient(object):
    def __init__(self, cfg, session=None):
        self.cfg = cfg
        self.s = session or requests.Session()
        self._sem = threading.BoundedSemaphore(cfg.max_concurrent)
        self._lock = threading.Lock()
        self.fails = 0
        self.open_until = 0.0
        self.active = 0
        self.last_failure = ""
        self.stats = {"requests": 0, "ok": 0, "failed": 0, "timeouts": 0, "rejected_by_breaker": 0}

    # ---- circuit breaker
    @property
    def circuit(self):
        if time.time() < self.open_until:
            return "open"
        return "half_open" if self.fails >= self.cfg.breaker_fails else "closed"

    def _ok(self):
        with self._lock:
            self.fails = 0
            self.open_until = 0.0

    def _bad(self, why=""):
        with self._lock:
            self.last_failure = why or self.last_failure
            self.fails += 1
            if self.fails >= self.cfg.breaker_fails:
                self.open_until = time.time() + self.cfg.breaker_cooldown_s

    def _call(self, method, path, timeout, **kw):
        try:
            return self.s.request(method, self.cfg.base_url + path, timeout=timeout, allow_redirects=False, **kw)
        except requests.ConnectTimeout:
            raise OllamaError("unavailable", "Ollama is not reachable: no connection within %d s" % timeout)       # nothing is listening there: not a slow model
        except requests.Timeout:
            self.stats["timeouts"] += 1
            raise OllamaError("timeout", "Ollama did not answer within %d s" % timeout)
        except requests.RequestException as e:
            raise OllamaError("unavailable", "Ollama is not reachable: %s" % str(e)[:120])

    def health(self):
        """GET /api/tags: reachability and whether the CONFIGURED model is installed. A missing model is reported, never pulled."""
        try:
            r = self._call("GET", "/api/tags", min(self.cfg.timeout_s, 8))
            if r.status_code != 200:
                return {"reachable": False, "status": r.status_code, "model": {"present": False}, "error": "Ollama answered HTTP %d: %s" % (r.status_code, server_reason(r)), "models": []}
            try:
                models = r.json().get("models", []) or []
            except (ValueError, AttributeError):
                return {"reachable": False, "status": 200, "model": {"present": False}, "error": "the server answered, but not like Ollama: check OLLAMA_URL", "models": []}
            names = [str(m.get("name", "")) for m in models][:20]
            want = self.cfg.model if ":" in self.cfg.model.rsplit("/", 1)[-1] else self.cfg.model + ":latest"     # as Ollama resolves it: no tag means :latest, not any tag
            for m in models:
                if want in (m.get("name"), m.get("model")):
                    d = m.get("details") or {}
                    return {"reachable": True, "models": names, "model": {"present": True, "digest": str(m.get("digest", ""))[:64], "size": m.get("size"),
                                                                           "parameter_size": d.get("parameter_size"), "quantization": d.get("quantization_level")}}
            return {"reachable": True, "models": names, "model": {"present": False}}
        except OllamaError as e:
            return {"reachable": False, "model": {"present": False}, "error": str(e), "models": []}
        except Exception as e:
            return {"reachable": False, "model": {"present": False}, "error": str(e)[:160], "models": []}

    def chat(self, evidence_json, system=None, schema=None, user_msg=None):
        """One structured chat completion (defaults: the alert-assessment prompt and schema; the detector passes its own). Retries only transport-level failures (AI_MAX_RETRIES). The caller validates the content."""
        if self.circuit == "open":
            self.stats["rejected_by_breaker"] += 1
            raise OllamaError("circuit_open", "Ollama is skipped for %d more s after repeated failures; the last one: %s" % (max(1, int(self.open_until - time.time())), self.last_failure or "not recorded"))
        last = None
        with self._sem:
            self.active += 1
            try:
                for _ in range(self.cfg.max_retries + 1):
                    if self.circuit == "open":
                        break
                    t0 = time.time()
                    self.stats["requests"] += 1
                    try:
                        r = self._call("POST", "/api/chat", self.cfg.timeout_s, json={
                            "model": self.cfg.model, "stream": False, "format": schema or JSON_SCHEMA, "keep_alive": self.cfg.keep_alive,
                            "options": model_options(self.cfg.num_thread, temperature=0, num_ctx=self.cfg.num_ctx, num_predict=self.cfg.num_predict),
                            "messages": [{"role": "system", "content": system or SYSTEM_PROMPT}, {"role": "user", "content": user_msg or user_message(evidence_json)}]})
                        if r.status_code != 200:
                            reason = server_reason(r)
                            if r.status_code == 404 and "model" in reason.lower():       # any other 404 is a wrong address, not a missing model
                                self._bad("model not installed")
                                raise OllamaError("model_missing", "Ollama does not have model \"%s\" (%s)" % (self.cfg.model, reason[:120]), 404)
                            msg = "Ollama answered HTTP %d: %s" % (r.status_code, reason)
                            self._bad(msg)
                            raise OllamaError("unavailable", msg, r.status_code)
                        if len(r.content) > self.cfg.max_response_chars * 8:
                            raise OllamaError("too_large", "Ollama response is larger than the allowed size")
                        try:
                            j = json.loads(r.text)
                        except ValueError:
                            self._bad()
                            raise OllamaError("bad_response", "Ollama returned a body that is not JSON")
                        content = (j.get("message") or {}).get("content")
                        if not isinstance(content, str):
                            self._bad()
                            raise OllamaError("bad_response", "Ollama response has no message content")
                        self._ok()
                        self.stats["ok"] += 1
                        return {"content": content, "duration_ms": int((time.time() - t0) * 1000), "prompt_tokens": j.get("prompt_eval_count"),
                                "output_tokens": j.get("eval_count"), "model": str(j.get("model") or self.cfg.model), "done_reason": j.get("done_reason")}
                    except OllamaError as e:
                        if e.kind in ("timeout", "unavailable"):
                            if e.status is None:
                                self._bad(str(e))
                        self.stats["failed"] += 1
                        last = e
                        if e.kind in ("model_missing", "too_large", "bad_response") or 400 <= (e.status or 0) < 500:
                            break       # retrying will not help
                raise last or OllamaError("unavailable", "Ollama request failed")
            finally:
                self.active -= 1
