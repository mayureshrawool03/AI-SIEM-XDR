"""Secret / sensitive-field redaction. Used for logs AND before any text reaches the AI model."""
import re

_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("url_creds", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")),
    ("kv_secret", re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|access[_-]?key|client[_-]?secret)\b(\s*[=:]\s*|\"\s*:\s*\")([^\s\"',;&]+)")),
    ("cli_secret", re.compile(r"(?i)(--?(?:password|passwd|token|secret|api-key|apikey)(?:=|\s+))([^\s]+)")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
]


def _luhn(num):
    ds = [int(c) for c in num if c.isdigit()]
    if not 13 <= len(ds) <= 16:
        return False
    s = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        s += d
    return s % 10 == 0


def redact_text(text):
    """Returns (redacted_text, number_of_redactions)."""
    if not text:
        return text, 0
    count = 0
    for name, rx in _PATTERNS:
        def sub(m, name=name):
            nonlocal count
            if name == "card" and not _luhn(m.group(0)):
                return m.group(0)
            count += 1
            if name == "kv_secret":
                return m.group(1) + m.group(2) + "[REDACTED]"
            if name == "cli_secret":
                return m.group(1) + "[REDACTED]"
            if name == "url_creds":
                return m.group(1) + "[REDACTED]@"
            return "[REDACTED:%s]" % name
        text = rx.sub(sub, text)
    return text, count


# ---------------------------------------------------------------- command lines (docs/process-telemetry.md)
# A command line is not log prose. Auditd and Sysmon report EVERY command, so secrets typed on a command line reach the SIEM unless they are removed here and, first, on the agent.
# Differences from redact_text: email-shaped text and card-like numbers are NOT masked (ssh alice@db01 and scp x u@host:/p are exactly the detail an investigation needs), and the common
# command-line forms of a secret are: a password glued to a short flag (mysql -pSecret), sshpass -p, curl -u user:pass, docker login -p, NAME_SECRET=value assignments, openssl pass:, --passphrase.
# The same cases are tested for the agent's copy of these rules (backend/tests/cmdline_redaction_vectors.json).
_CMD_FROM_TEXT = ("private_key", "aws_key", "jwt", "bearer", "url_creds", "kv_secret", "cli_secret")
_CMD_PATTERNS = [
    ("mysql_p", re.compile(r"((?i:\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mariadb|mariadb-dump))(?:\.exe)?\b[^\n|;&]*?\s-p)([^\s-]\S*)")),
    ("sshpass_p", re.compile(r"(\bsshpass\s+-p\s*)(\S+)")),
    ("docker_login_p", re.compile(r"(\b(?:docker|podman)\s+login\b[^\n|;&]*?\s-p\s*)(\S+)")),
    ("curl_user", re.compile(r"(\s(?:-u|--user|--proxy-user)(?:\s+|=)[\"']?)([^\s:\"']+:)([^\s\"']+)")),
    ("env_secret", re.compile(r"(?i)(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|PASSPHRASE)[A-Z0-9_]*=[\"']?)([^\s\"']+)")),
    ("openssl_pass", re.compile(r"(\s-(?:pass|passin|passout)\s+pass:)(\S+)")),
    ("secret_flag", re.compile(r"(--(?:passphrase|pass|passwd|pwd|auth-token|bearer-token)(?:=|\s+))(\S+)")),
]


def redact_cmdline(text):
    """Returns (redacted_text, number_of_redactions) for a process command line."""
    if not text:
        return text, 0
    count = 0
    for name, rx in _PATTERNS:
        if name not in _CMD_FROM_TEXT:
            continue

        def sub(m, name=name):
            nonlocal count
            count += 1
            if name == "kv_secret":
                return m.group(1) + m.group(2) + "[REDACTED]"
            if name == "cli_secret":
                return m.group(1) + "[REDACTED]"
            if name == "url_creds":
                return m.group(1) + "[REDACTED]@"
            return "[REDACTED:%s]" % name
        text = rx.sub(sub, text)
    for name, rx in _CMD_PATTERNS:
        def sub2(m, name=name):
            nonlocal count
            if m.group(m.lastindex) == "[REDACTED]" or m.group(m.lastindex).startswith("[REDACTED"):
                return m.group(0)                      # already masked by the text patterns above
            count += 1
            return m.group(1) + (m.group(2) if name == "curl_user" else "") + "[REDACTED]"
        text = rx.sub(sub2, text)
    return text, count


def redact_obj(o):
    """Recursively redact strings in a JSON-like object. Returns (obj, count)."""
    total = 0
    if isinstance(o, str):
        return redact_text(o)
    if isinstance(o, list):
        out = []
        for v in o:
            r, c = redact_obj(v)
            out.append(r)
            total += c
        return out, total
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if isinstance(k, str) and re.search(r"(?i)pass(word)?|secret|token|api_?key|private", k) and isinstance(v, str):
                out[k] = "[REDACTED]"
                total += 1
                continue
            r, c = redact_obj(v)
            out[k] = r
            total += c
        return out, total
    return o, 0
