"""Shared bits for server-side collectors: enrollment, identity persistence, batched authenticated POSTs."""
import json
import os
import random
import time
import uuid
from datetime import datetime, timezone

import requests

from siemcommon.config import env
from siemcommon.logutil import get_logger

SERVER = env("INGEST_URL", "https://ingest:8482").rstrip("/")
CA = env("INGEST_CA_FILE", "/certs/ca.pem")


def now_iso():
    d = datetime.now(timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (d.microsecond // 1000)


class Client(object):
    def __init__(self, name, version, token_env, state_path, scope_prefix):
        self.log = get_logger(name)
        self.name, self.version, self.prefix = name, version, scope_prefix
        self.s = requests.Session()
        self.s.verify = CA
        self.state_path = state_path
        self.ident = None
        if os.path.exists(state_path):
            self.ident = json.load(open(state_path))
        else:
            tok = env(token_env, required=True)
            while self.ident is None:
                try:
                    r = self.s.post(SERVER + "/v1/enroll", json={"token": tok, "hostname": name, "agent_version": version,
                                                                   "runtime": "python-collector"}, timeout=15)
                    if r.status_code != 200:
                        raise RuntimeError("enroll HTTP %s %s" % (r.status_code, r.text[:100]))
                    ident = r.json()
                    # Persist BEFORE using it: the enrollment token is single-use, losing the key means re-enrolling.
                    fd = os.open(state_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w") as f:
                        json.dump(ident, f)
                    self.ident = ident
                except PermissionError as e:
                    raise SystemExit("cannot persist collector identity to %s (%s): fix the volume permissions; the enrollment token has been consumed and must be re-issued" % (state_path, e))
                except Exception as e:
                    self.log.warning("waiting for ingest/enrollment: %s", e)
                    time.sleep(5)
        self.s.headers["Authorization"] = "Bearer %s.%s" % (self.ident["agent_id"], self.ident["api_key"])
        self.pending = []

    def event(self, family, asset_id, hostname, payload, kind="host", source="", ts=None):
        return {"schema_version": "1.0", "event_id": "ev-" + uuid.uuid4().hex, "family": family, "timestamp": ts or now_iso(),
                "agent": {"id": self.ident["agent_id"], "version": self.version, "runtime": "python-collector", "type": "collector"},
                "asset": {"id": asset_id, "hostname": hostname, "kind": kind},
                "provenance": {"collector": self.name, "source": source}, "payload": payload}

    def send(self, events, attempts=6):
        for i in range(0, len(events), 200):
            batch = events[i:i + 200]
            for a in range(attempts):
                try:
                    r = self.s.post(SERVER + "/v1/events", json={"events": batch}, timeout=30)
                    if r.status_code == 202:
                        rej = r.json().get("rejected", [])
                        if rej:
                            self.log.warning("server rejected %d events: %s", len(rej), rej[0])
                        break
                    if r.status_code in (429, 503):
                        time.sleep(min(int(r.headers.get("Retry-After", "2")), 30))
                        continue
                    self.log.error("send failed HTTP %s %s", r.status_code, r.text[:200])
                    break
                except requests.RequestException as e:
                    self.log.warning("send error %s; retry", type(e).__name__)
                    time.sleep(min(2 ** a, 30) * (0.5 + random.random() / 2))
