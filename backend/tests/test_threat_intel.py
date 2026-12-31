"""Threat intelligence end to end, without network or database: feed parsing, the worker's protections when it downloads, what a sync may and may not change (failed and suspicious downloads,
replace mode, expiry), and how the processor matches indicators against events. The schedule itself is in test_iocsync_interval.py; the API (addresses, settings, access control) in
backend/api/test/threat_intel.test.cjs."""
import contextlib
import datetime
import importlib.util
import os
import sys
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("../services/feeds", "../services/processor", "../services/common"):
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, p)))

import iocfeed  # noqa: E402
import iocfetch  # noqa: E402
import iocsync as I  # noqa: E402
from test_iocsync_interval import Clock, Fetcher, make, src, T0  # noqa: E402

MIN = datetime.timedelta(minutes=1)


# ------------------------------------------------------------------ parsing
def test_plain_list_skips_comments_and_blank_lines_and_detects_types():
    items, errs = iocfeed.parse_upload("# header\n\n198.51.100.7\nEvil.Example.com  80\n" + "a" * 64 + "\n", "text")
    assert not errs
    assert [(i["type"], i["value"]) for i in items] == [("ip", "198.51.100.7"), ("domain", "Evil.Example.com"), ("hash", "a" * 64)]
    assert items[1]["confidence"] == "80"                                       # an optional second column is the confidence


def test_csv_with_and_without_a_header_row():
    items, _ = iocfeed.parse_upload("type,value,confidence,tags\nip,198.51.100.7,90,c2;botnet\n", "csv")
    assert (items[0]["type"], items[0]["value"], items[0]["confidence"], items[0]["tags"]) == ("ip", "198.51.100.7", "90", "c2;botnet")
    items, _ = iocfeed.parse_upload("198.51.100.8,70,c2,a note\n", "csv")
    assert (items[0]["value"], items[0]["confidence"], items[0]["tags"], items[0]["description"]) == ("198.51.100.8", "70", "c2", "a note")


def test_json_feed_accepts_a_list_or_an_object_and_refuses_other_shapes():
    s, _, _, _ = make([src("j")])
    assert s.parse(dict(src("j"), format="json"), '["198.51.100.7", {"type": "domain", "value": "evil.example.com"}]')[0][0]["type"] == "ip"
    assert len(s.parse(dict(src("j"), format="json"), '{"indicators": ["198.51.100.7"]}')[0]) == 1
    assert s.parse(dict(src("j"), format="json"), "{not json")[1] == "the download is not valid JSON"
    assert "list of indicators" in s.parse(dict(src("j"), format="json"), '{"a": 1}')[1]


def test_validation_dedupes_refuses_unsupported_kinds_and_keeps_good_rows():
    items = [{"type": "ip", "value": "198.51.100.7", "confidence": 50}, {"type": "ip", "value": "198.51.100.7", "confidence": 95}, {"type": "ip", "value": "2001:db8::1"},
             {"type": "url", "value": "http://x.example/a"}, {"type": "ip", "value": "127.0.0.1"}, {"type": "hash", "value": "abc"}, {"type": "domain", "value": "evil.example.com"}]
    rows, errs, dup = iocfeed.validate_indicators(items, now=T0)
    assert sorted(r["value"] for r in rows) == ["198.51.100.7", "evil.example.com"] and dup == 1
    assert [r["confidence"] for r in rows if r["value"] == "198.51.100.7"] == [95]
    assert len(errs) == 4 and any("IPv6" in e["error"] for e in errs) and any("not supported" in e["error"] for e in errs)


def test_expiry_in_the_past_or_too_far_is_refused():
    assert iocfeed.parse_expiry("2020-01-01", T0)[1].startswith("expires is in the past")
    assert iocfeed.parse_expiry("2040-01-01", T0)[1].startswith("expires is more than")
    assert iocfeed.parse_expiry("2026-12-31", T0)[0] == datetime.datetime(2026, 12, 31)


# ------------------------------------------------------------------ the worker's download protections
class Resp(object):
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code, self.headers, self.body = status, headers or {}, body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]


class Session(object):
    def __init__(self, *responses):
        self.responses, self.calls, self.trust_env = list(responses), [], True

    def get(self, url, headers=None, **kw):
        self.calls.append((url, dict(headers or {})))
        return self.responses.pop(0)


def fetcher(*responses, **kw):
    s = Session(*responses)
    return iocfetch.SafeFetcher(session=s, **kw), s


def test_internal_and_metadata_addresses_are_refused_before_any_request():
    for u in ["http://feeds.example.net/x", "https://169.254.169.254/latest/meta-data/", "https://10.0.0.5/x", "https://localhost/x", "https://metadata.google.internal/x",
              "https://kubernetes.default.svc/x", "https://user:pw@feeds.example.net/x", "https://feeds.example.net:22/x", "https://[::1]/x"]:
        f, s = fetcher()
        with pytest.raises(iocfetch.FetchError):
            f.get(u)
        assert s.calls == [], u


def test_a_redirect_to_an_internal_address_is_refused_and_the_credential_never_follows_it():
    f, s = fetcher(Resp(302, headers={"Location": "https://169.254.169.254/latest/"}))
    with pytest.raises(iocfetch.FetchError) as e:
        f.get("https://feeds.example.net/l.txt", headers={"X-API-Key": "SECRET123456"})
    assert "SECRET123456" not in str(e.value) and len(s.calls) == 1
    f, s = fetcher(Resp(302, headers={"Location": "https://other.example.org/l.txt"}), Resp(200, b"198.51.100.7\n"))
    f.get("https://feeds.example.net/l.txt", headers={"X-API-Key": "SECRET123456"})
    assert s.calls[0][1].get("X-API-Key") == "SECRET123456" and "X-API-Key" not in s.calls[1][1]       # sent to the configured host only


def test_redirect_and_size_limits():
    f, _ = fetcher(*[Resp(302, headers={"Location": "https://feeds.example.net/n"})] * (iocfetch.MAX_REDIRECTS + 2))
    with pytest.raises(iocfetch.FetchError, match="redirects"):
        f.get("https://feeds.example.net/l.txt")
    f, _ = fetcher(Resp(200, b"x" * 10, {"Content-Length": "999999"}), max_bytes=1000)
    with pytest.raises(iocfetch.FetchError, match="limit"):
        f.get("https://feeds.example.net/l.txt")                               # declared size over the limit: refused without reading it
    f, _ = fetcher(Resp(200, b"x" * 5000), max_bytes=1000)
    with pytest.raises(iocfetch.FetchError, match="limit"):
        f.get("https://feeds.example.net/l.txt")                               # no Content-Length: refused while streaming


def test_a_dns_answer_that_includes_a_private_address_refuses_the_host():
    ok = lambda *a: [(0, 0, 0, "", ("93.184.216.34", 443))]  # noqa: E731
    mixed = lambda *a: [(0, 0, 0, "", ("93.184.216.34", 443)), (0, 0, 0, "", ("10.0.0.7", 443))]  # noqa: E731
    meta = lambda *a: [(0, 0, 0, "", ("169.254.169.254", 443))]  # noqa: E731
    assert iocfetch._vet("feeds.example.net", 443, ok) == ["93.184.216.34"]
    for r in (mixed, meta):
        with pytest.raises(iocfetch.FetchError, match="non-public"):
            iocfetch._vet("feeds.example.net", 443, r)


def test_an_http_error_is_a_failure_and_a_refused_credential_says_so_without_the_secret():
    f, _ = fetcher(Resp(403))
    with pytest.raises(iocfetch.FetchError, match="refused the credential"):
        f.get("https://feeds.example.net/l.txt", headers={"Authorization": "Bearer SECRET123456"})
    f, _ = fetcher(Resp(503))
    with pytest.raises(iocfetch.FetchError, match="HTTP 503"):
        f.get("https://feeds.example.net/l.txt")


# ------------------------------------------------------------------ what a sync may change
def sync(sources, text, clock=None):
    s, ch, clock, _ = make(sources, clock)
    s.fetcher_factory = lambda deadline: Fetcher([], text)
    return s, ch, clock


def live(ch, feed):
    latest = {}
    for r in ch.items:
        if r["feed"] == feed:
            latest[(r["ioc_type"], r["value"])] = r
    return sorted(v["value"] for v in latest.values() if not v.get("removed"))


def lines(*ips):
    return "# list\n" + "".join(ip + "\n" for ip in ips)


def test_a_failed_download_changes_nothing():
    s, ch, clock = sync([src("f", 1, 5)], lines("198.51.100.7", "198.51.100.8"))
    assert s.tick()["ran"][0]["status"] == "ok" and live(ch, "f") == ["198.51.100.7", "198.51.100.8"]
    n = len(ch.items)
    s.fetcher_factory = lambda deadline: (_ for _ in ()).throw(I.feedlib.FetchError("HTTP 503"))
    clock.advance(minutes=5)
    assert s.tick()["ran"][0]["status"] == "failed"
    assert len(ch.items) == n and live(ch, "f") == ["198.51.100.7", "198.51.100.8"]          # nothing written, nothing withdrawn


def test_a_download_that_is_mostly_invalid_is_refused_as_a_format_change():
    s, ch, clock = sync([src("f", 1, 5)], lines("198.51.100.7"))
    s.tick()
    s.fetcher_factory = lambda deadline: Fetcher([], "<html>\nnot a list\nstill not\n198.51.100.9\n")
    clock.advance(minutes=5)
    r = s.tick()["ran"][0]
    assert r["status"] == "failed" and "rejected" in r["message"] and live(ch, "f") == ["198.51.100.7"]


def test_an_empty_download_is_a_failure_not_a_wipe():
    s, ch, clock = sync([dict(src("f", 1, 5), replace_mode=1)], lines("198.51.100.7"))
    s.tick()
    s.fetcher_factory = lambda deadline: Fetcher([], "# nothing today\n")
    clock.advance(minutes=5)
    r = s.tick()["ran"][0]
    assert r["status"] == "failed" and "no valid indicators" in r["message"] and live(ch, "f") == ["198.51.100.7"]


def test_replace_mode_withdraws_what_the_feed_dropped_and_keep_mode_does_not():
    for replace, expected in ((1, ["198.51.100.1", "198.51.100.2", "198.51.100.3"]), (0, ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"])):
        s, ch, clock = sync([dict(src("f", 1, 5), replace_mode=replace)], lines("198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"))
        s.tick()
        s.fetcher_factory = lambda deadline: Fetcher([], lines("198.51.100.1", "198.51.100.2", "198.51.100.3"))
        clock.advance(minutes=5)
        r = s.tick()["ran"][0]
        assert r["status"] == "ok" and live(ch, "f") == expected, replace
        assert r["withdrawn"] == (1 if replace else 0)


def test_replace_mode_refuses_a_truncated_download_that_would_withdraw_most_indicators():
    ips = ["198.51.100.%d" % i for i in range(1, 41)]
    s, ch, clock = sync([dict(src("f", 1, 5), replace_mode=1)], lines(*ips))
    s.tick()
    s.fetcher_factory = lambda deadline: Fetcher([], lines(*ips[:5]))                       # 35 of 40 would be withdrawn
    clock.advance(minutes=5)
    r = s.tick()["ran"][0]
    assert r["status"] == "failed" and "truncated" in r["message"] and live(ch, "f") == sorted(ips)


def test_indicators_of_a_feed_with_expiry_are_renewed_on_every_sync_even_when_unchanged():
    s, ch, clock = sync([dict(src("f", 1, 5), expire_days=7)], lines("198.51.100.7"))
    r = s.tick()["ran"][0]
    assert r["status"] == "ok"
    first = [x for x in ch.items if x["feed"] == "f"][-1]["expires_ts"]
    assert first == (T0 + datetime.timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    clock.advance(minutes=5)
    r = s.tick()["ran"][0]
    assert r["status"] == "ok"                                                               # not skipped as "unchanged": the expiry has to move forward
    assert [x for x in ch.items if x["feed"] == "f"][-1]["expires_ts"] == (T0 + 5 * MIN + datetime.timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")


def test_a_feed_without_expiry_writes_indicators_that_never_expire_and_carry_tags_and_confidence():
    s, ch, clock = sync([dict(src("f", 1, 5), tags=["osint", "c2"], default_confidence=77)], lines("198.51.100.7"))
    s.tick()
    row = [x for x in ch.items if x["feed"] == "f"][-1]
    assert (row["expires_ts"], row["confidence"], row["tags"]) == ("1970-01-01 00:00:00", 77, ["osint", "c2"])


def test_a_disabled_feed_is_not_downloaded():
    s, ch, clock = sync([dict(src("f", 1, 5), enabled=0)], lines("198.51.100.7"))
    r = s.tick()
    assert r["ran"] == [] and ch.imports == [] and any(x["status"] == "disabled" for x in ch.status)


def test_invalid_settings_stop_the_sync_before_any_download():
    log = []
    s, ch, clock, _ = make([dict(src("f", 1, 5), url="https://169.254.169.254/x")])
    s.fetcher_factory = lambda deadline: Fetcher(log, lines("198.51.100.7"))
    r = s.tick()["ran"][0]
    assert r["status"] == "failed" and "settings are not valid" in r["message"] and log == []
    s, ch, clock, _ = make([dict(src("g", 1, 5), auth_env="TI_FEED_NOPE", auth_header="X-API-Key")])
    s.fetcher_factory = lambda deadline: Fetcher(log, lines("198.51.100.7"))
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("TI_FEED_NOPE", None)
        r = s.tick()["ran"][0]
    assert r["status"] == "failed" and "not available" in r["message"] and log == []


def test_every_sync_is_audited():
    s, ch, clock = sync([src("f", 1, 5)], lines("198.51.100.7"))
    s.tick()
    assert ch.audit and ch.audit[-1]["action"] == "ioc.feed.sync" and ch.audit[-1]["user"] == "feeds-worker" and ch.audit[-1]["resource"] == "f"


# ------------------------------------------------------------------ matching (processor)
@pytest.fixture(scope="module")
def pm():
    for n in ("confluent_kafka", "confluent_kafka.admin"):
        sys.modules.setdefault(n, mock.MagicMock())                                  # the processor module imports kafka; matching does not use it
    path = os.path.abspath(os.path.join(HERE, "../services/processor/main.py"))
    spec = importlib.util.spec_from_file_location("processor_main_threat_intel", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class IocCH(object):
    def __init__(self, rows, allow=()):
        self.rows, self.allow, self.sql = rows, allow, []

    def query(self, sql, params=None):
        self.sql.append(sql)
        if "ioc_allowlist" in sql:
            return [{"ioc_type": t, "value": v} for t, v in self.allow]
        return self.rows


def store(pm, rows, allow=()):
    s = pm.IOCStore()
    s.load(IocCH(rows, allow))
    return s


def ioc(typ, value, feed="feodo", conf=90, tags=("c2",)):
    return {"ioc_type": typ, "value": value, "feed": feed, "confidence": conf, "tags": list(tags), "feed_ts": "2026-12-02 10:00:00"}


def test_matches_ip_domain_subdomain_and_hash_in_event_text(pm):
    s = store(pm, [ioc("ip", "198.51.100.7"), ioc("domain", "evil.example.com"), ioc("hash", "a" * 64)])
    hits = s.lookup("conn to 198.51.100.7 via login.evil.example.com sha256=" + "A" * 64)
    assert sorted((t, v) for t, v, _ in hits) == [("domain", "evil.example.com"), ("hash", "a" * 64), ("ip", "198.51.100.7")]
    assert s.lookup("nothing to see: 198.51.100.8 good.example.com") == []
    assert [v for _, v, _ in s.lookup("x", extra_ips=["198.51.100.7"])] == ["198.51.100.7"]       # structured fields (src_ip / dst_ip) are matched too
    assert s.lookup("notevil.example.com") == []                                                  # a different registrable name is not a match


def test_allowlisted_indicators_do_not_match_and_an_empty_store_matches_nothing(pm):
    s = store(pm, [ioc("ip", "198.51.100.7"), ioc("domain", "evil.example.com")], allow=[("ip", "198.51.100.7")])
    assert [v for _, v, _ in s.lookup("198.51.100.7 evil.example.com")] == ["evil.example.com"]
    assert store(pm, []).lookup("198.51.100.7") == [] and store(pm, []).loaded == 0


def test_expired_indicators_are_not_loaded(pm):
    c = IocCH([])
    pm.IOCStore().load(c)
    assert "expires_ts" in c.sql[0] and "now()" in c.sql[0] and "removed = 0" in c.sql[0]         # the database filters expired and withdrawn indicators out of what is loaded


def test_a_match_records_the_indicator_feed_confidence_asset_evidence_and_an_alert(pm):
    s = store(pm, [ioc("ip", "198.51.100.7", conf=90)])
    ne = {"event_id": "e1", "ts": "2026-12-02 10:00:00.000", "ingest_ts": "2026-12-02 10:00:01.000", "asset_id": "a1", "hostname": "web-1", "agent_id": "ag1", "user": "root", "src_ip": "10.0.0.5",
          "dst_ip": "198.51.100.7", "process": "curl", "location": "", "message": "connect", "severity": 3, "synthetic": 0}
    out = []
    fake = mock.MagicMock(ioc=s)
    fake.mk_alert = lambda ne_, rid, lvl, desc, groups, mitre, source, ctx=None: {"rule_id": rid, "level": lvl, "description": desc, "groups": groups, "context": ctx}
    pm.Processor.ioc_scan(fake, ne, "connect to 198.51.100.7:443", [ne["dst_ip"]], out)
    tables = [t for _, t, _ in out]
    assert tables == ["ioc_matches", "alerts"]
    m = out[0][2]
    assert (m["ioc_type"], m["ioc_value"], m["feed"], m["confidence"], m["hostname"], m["event_id"], m["severity"]) == ("ip", "198.51.100.7", "feodo", 90, "web-1", "e1", 12)
    assert "198.51.100.7" in m["evidence"] and m["ts"] == ne["ts"] and m["feed_ts"]
    assert out[1][2]["rule_id"] == "sx-ioc-100" and "Threat intel match" in out[1][2]["description"]
    assert ne["severity"] == 12                                                                    # the event itself is raised to the match severity


def test_match_severity_follows_confidence(pm):
    for conf, lvl in ((95, 12), (80, 12), (60, 10), (50, 10), (20, 7)):
        s = store(pm, [ioc("ip", "198.51.100.7", conf=conf)])
        out = []
        fake = mock.MagicMock(ioc=s)
        fake.mk_alert = lambda *a, **k: {}
        ne = {"event_id": "e", "ts": "t", "asset_id": "a", "hostname": "h", "synthetic": 0, "severity": 0}
        pm.Processor.ioc_scan(fake, ne, "198.51.100.7", [], out)
        assert out[0][2]["severity"] == lvl, conf


def test_ipv6_urls_and_unsupported_types_are_not_loaded_into_the_matcher(pm):
    s = store(pm, [ioc("url", "http://evil.example.com/a"), ioc("email", "a@b.c")])
    assert s.lookup("http://evil.example.com/a a@b.c") == [] and (s.ip, s.domain, s.hash) == ({}, {}, {})
