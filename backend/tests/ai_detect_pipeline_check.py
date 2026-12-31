#!/usr/bin/env python3
"""Runs the REAL detector against a real ClickHouse (all migrations applied) with seeded hosts and a scripted Ollama (backend/tests/fake_ollama.py; its answer is chosen by writing ok, error500, missing_model, slow, garbage or invalid_cites to /tmp/ai_detect_ollama_mode). NOT part of CI: it needs a
ClickHouse on 127.0.0.1:19123 (user default, no password) and an Ollama-compatible server on 127.0.0.1:19191. It exists so the whole path (collect, score, model, validate,
persist) can be checked without a real model:   python3 backend/tests/ai_detect_pipeline_check.py seed ;  python3 backend/tests/ai_detect_pipeline_check.py <label>"""
import os, sys, json, time
sys.path[:0] = ['' + os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'services', 'ai') + '', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'services', 'common')]
os.environ.update(OLLAMA_URL='http://127.0.0.1:19191', OLLAMA_MODEL='qwen2.5:3b', AI_DETECT_MODE='shadow', AI_ALLOW_EXTERNAL='true', AI_TIMEOUT_S='6', AI_MAX_RETRIES='0', CLICKHOUSE_URL='http://127.0.0.1:19123')
from siemcommon.ch import CH
from aiconfig import load_config
from aiclient import OllamaClient
import aidetect
ch = CH(url='http://127.0.0.1:19123', user='default', password='')
def sql(s):
    import requests
    r = requests.post('http://127.0.0.1:19123/?database=siem', data=s.encode(), timeout=120)
    if r.status_code != 200: raise RuntimeError(r.text[:300])
    return r.text
def reset():
    for t in ['events','alerts','ai_findings','ai_detect_scans','ai_detect_runs','ai_alert_log','ai_finding_reviews']: sql('TRUNCATE TABLE siem.%s' % t)
def seed():
    # web-01: 7 days of steady traffic, 3 distinct normal message shapes, then a window that spikes with never-seen patterns, a new IP and a new user
    sql("""INSERT INTO siem.events (event_id,ts,ingest_ts,family,asset_id,hostname,user,src_ip,process,message,rule_groups)
      SELECT concat('web-b-', toString(number)), now() - INTERVAL (50 + number * 7) MINUTE, now(), 'log', 'a-web', 'web-01', 'svc', '10.0.0.5', 'nginx', concat('GET /health ok ', toString(number % 50)), []
      FROM numbers(1400)""")
    sql("""INSERT INTO siem.events (event_id,ts,ingest_ts,family,asset_id,hostname,user,src_ip,process,message,rule_groups)
      SELECT concat('web-w-', toString(number)), now() - INTERVAL (number % 25) MINUTE, now(), 'log', 'a-web', 'web-01', if(number % 3 = 0, 'mallory', 'svc'), if(number % 2 = 0, '203.0.113.50', '10.0.0.5'), if(number % 4 = 0, 'curl', 'nginx'),
        concat('authentication failure for invalid user attempt ', toString(number)), ['authentication_failed'] FROM numbers(300)""")
    # steady-01: same long baseline and a normal window (should score below the threshold)
    sql("""INSERT INTO siem.events (event_id,ts,ingest_ts,family,asset_id,hostname,user,src_ip,process,message,rule_groups)
      SELECT concat('st-', toString(number)), now() - INTERVAL (number * 7) MINUTE, now(), 'log', 'a-steady', 'steady-01', 'svc', '10.0.0.5', 'nginx', concat('GET /health ok ', toString(number % 50)), [] FROM numbers(1500)""")
    # new-01: a genuine spike but only 3 hours of history (cold start)
    sql("""INSERT INTO siem.events (event_id,ts,ingest_ts,family,asset_id,hostname,user,src_ip,process,message,rule_groups)
      SELECT concat('nw-', toString(number)), now() - INTERVAL (number % 150) MINUTE, now(), 'log', 'a-new', 'new-01', if(number % 3 = 0, 'mallory', 'svc'), '203.0.113.60', 'sshd', concat('Failed password attempt ', toString(number)), ['authentication_failed'] FROM numbers(400)""")
    # quiet-01: only 2 events in the window (below the minimum)
    sql("""INSERT INTO siem.events (event_id,ts,ingest_ts,family,asset_id,hostname,user,src_ip,process,message,rule_groups)
      SELECT concat('q-', toString(number)), now() - INTERVAL (number * 400) MINUTE, now(), 'log', 'a-quiet', 'quiet-01', 'svc', '10.0.0.5', 'cron', 'job ran', [] FROM numbers(30)""")
def run(label):
    cfg = load_config(); client = OllamaClient(cfg); d = aidetect.Detector(cfg, ch, client)
    n = d.tick()
    rows = sql("SELECT asset_id, outcome, cold_start, round(anomaly_score,3), window_events, error_kind FROM siem.ai_detect_scans ORDER BY ts, asset_id FORMAT TSV")
    f = sql("SELECT asset_id, title, risk_band, risk_score, confidence, category FROM siem.ai_findings FINAL FORMAT TSV")
    runs = sql("SELECT outcome, candidates, scans, model_calls, findings, below_threshold, cold_start, deferred, model_errors, error_kind FROM siem.ai_detect_runs ORDER BY ts DESC LIMIT 1 FORMAT TSV")
    print('run:', runs.strip())
    print('==', label, '| scans:', n, '| enabled:', cfg.enabled, cfg.detect_enabled, cfg.detect_mode); print(rows.strip() or '(no scan rows)'); print('findings:', f.strip() or '(none)'); print('stats:', {k: v for k, v in d.stats.items() if v})
    return d
if __name__ == '__main__':
    what = sys.argv[1]
    if what == 'seed': reset(); seed(); print('seeded')
    else: run(what)
