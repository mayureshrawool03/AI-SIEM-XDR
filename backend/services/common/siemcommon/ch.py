"""Minimal ClickHouse HTTP client (no third-party driver). Uses server-side parameter binding."""
import json
import re

import requests

from .config import env


def ch_param(v):
    """ClickHouse HTTP query parameters: arrays must be sent as a literal like ['a','b'] (a Python list would be sent as repeated parameters)."""
    if isinstance(v, (list, tuple)):
        return "[" + ",".join("'" + str(x).replace("\\", "\\\\").replace("'", "\\'") + "'" if not isinstance(x, (int, float)) else str(x) for x in v) + "]"
    return v


_TS_PARAM = re.compile(r"\{(\w+):DateTime64\((\d)\)\}")


def utc_params(sql):
    """A typed time parameter ({a:DateTime64(3)}) is parsed in the ClickHouse SERVER's time zone, which shifts every range when that is not UTC.
    Parse it as UTC explicitly (works on any server version and zone)."""
    return _TS_PARAM.sub(r"toDateTime64({\1:String}, \2, 'UTC')", sql)


class CH(object):
    def __init__(self, url=None, user=None, password=None, database="siem"):
        self.url = url or env("CLICKHOUSE_URL", "http://clickhouse:8123")
        self.user = user
        self.password = password
        self.database = database
        self.s = requests.Session()

    def _auth(self):
        return (self.user, self.password) if self.user else None

    def ping(self):
        r = self.s.get(self.url + "/ping", timeout=3)
        return r.status_code == 200

    def command(self, sql, params=None, database=None, timeout=60, settings=None):
        sql = utc_params(sql)
        q = {"database": database or self.database}
        q.update(settings or {})      # e.g. max_execution_time, max_rows_to_read: sent as ClickHouse settings for this query only
        for k, v in (params or {}).items():
            q["param_" + k] = ch_param(v)
        r = self.s.post(self.url, params=q, data=sql.encode("utf-8"), auth=self._auth(), timeout=timeout)
        if r.status_code != 200:
            raise RuntimeError("clickhouse error %s: %s" % (r.status_code, r.text[:500]))
        return r.text

    def query(self, sql, params=None, timeout=60, settings=None):
        text = self.command(sql.rstrip().rstrip(";") + " FORMAT JSONEachRow", params, timeout=timeout, settings=settings)
        return [json.loads(l) for l in text.splitlines() if l.strip()]

    def query_iter(self, sql, params=None, timeout=600, settings=None):
        """Like query(), but yields rows while the answer is still arriving, so a large result (the whole CVE feed) is never held as one string AND one list of rows."""
        sql = utc_params(sql.rstrip().rstrip(";") + " FORMAT JSONEachRow")
        q = {"database": self.database}
        q.update(settings or {})
        for k, v in (params or {}).items():
            q["param_" + k] = ch_param(v)
        r = self.s.post(self.url, params=q, data=sql.encode("utf-8"), auth=self._auth(), timeout=timeout, stream=True)
        try:
            if r.status_code != 200:
                raise RuntimeError("clickhouse error %s: %s" % (r.status_code, r.text[:500]))
            for line in r.iter_lines():
                if line:
                    yield json.loads(line.decode("utf-8", "replace"))        # one undecodable byte must not fail a whole stream (query() already tolerates it through r.text)
        finally:
            r.close()

    def insert(self, table, rows, timeout=60):
        if not rows:
            return 0
        body = "\n".join(json.dumps(r, separators=(",", ":"), default=str) for r in rows)
        q = {"database": self.database,
             "query": "INSERT INTO %s FORMAT JSONEachRow" % table,
             "date_time_input_format": "best_effort",
             "input_format_skip_unknown_fields": "1"}
        r = self.s.post(self.url, params=q, data=body.encode("utf-8"), auth=self._auth(), timeout=timeout)
        if r.status_code != 200:
            raise RuntimeError("clickhouse insert %s failed %s: %s" % (table, r.status_code, r.text[:500]))
        return len(rows)
