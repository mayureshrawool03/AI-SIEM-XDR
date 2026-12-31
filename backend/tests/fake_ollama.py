"""A scripted Ollama for backend/tests/ai_detect_pipeline_check.py: /api/tags and /api/chat. MODE (file /tmp/ai_detect_ollama_mode) = ok | missing_model | slow | garbage | invalid_cites | error500 | suspicious_uncited"""
import json, os, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
def mode(): 
    try: return open('/tmp/ai_detect_ollama_mode').read().strip()
    except Exception: return 'ok'
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body):
        b = json.dumps(body).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == '/api/tags':
            m = mode(); return self.send(200, {'models': [] if m == 'missing_model' else [{'name': 'qwen2.5:3b', 'digest': 'abc123def4567890'}]})
        self.send(404, {})
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0)); req = json.loads(self.rfile.read(n) or b'{}'); m = mode()
        if m == 'error500': return self.send(500, {'error': 'llama runner process has terminated: signal: killed'})
        if m == 'missing_model': return self.send(404, {'error': 'model "qwen2.5:3b" not found, try pulling it first'})
        if m == 'slow': time.sleep(20)
        if m == 'garbage': return self.send(200, {'model': 'qwen2.5:3b', 'message': {'content': 'I think this host looks suspicious!'}, 'done': True, 'done_reason': 'stop', 'eval_count': 9})
        ev = req['messages'][-1]['content']; ref = 'STATS'
        sus = {'verdict': 'suspicious', 'summary': 'The window has a volume spike and patterns never seen on this host.', 'uncertainty': 'Only a sample of events was provided.',
               'findings': [{'title': 'Burst of never-seen authentication errors', 'category': 'credential_access', 'risk': 'medium', 'confidence': 'medium', 'explanation': 'The event rate is far above this host baseline and new message patterns appeared.',
                             'evidence_refs': [ref if m != 'invalid_cites' else 'E99'], 'mitre_ids': ['T1110'], 'what_would_confirm': ['Check the sign-in records in the window.'], 'benign_explanations': ['A deployment or a new batch job.'], 'missing_telemetry': ['Network flow data.']}]}
        ben = {'verdict': 'benign_likely', 'summary': 'The deviation is mild.', 'uncertainty': 'Short window.', 'findings': []}
        out = sus if 'never_seen_in_baseline' in ev else ben
        self.send(200, {'model': 'qwen2.5:3b', 'message': {'content': json.dumps(out)}, 'done': True, 'done_reason': 'stop', 'eval_count': 120, 'total_duration': 2000000000})
HTTPServer(('127.0.0.1', 19191), H).serve_forever()
