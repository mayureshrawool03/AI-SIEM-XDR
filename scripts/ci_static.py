#!/usr/bin/env python3
"""Static checks for the repository (no network, no build, nothing written). Run by scripts/ci.sh and the pipeline; also fine to run by hand:  python3 scripts/ci_static.py [check ...]

Checks:  python    every .py parses (no .pyc is written)
         node      every .js / .cjs / .mjs passes `node --check` (browser modules are checked as ES modules)
         shell     every .sh passes `bash -n`, has a shebang and no CRLF
         data      every .json parses; every YAML file (k8s manifests, compose, pipelines) parses
         migrations  numbering has no gaps or duplicates, every CREATE / ADD COLUMN is idempotent, migrations from 007 on have a rollback
         ignore    .gitignore keeps secrets, certificates, backups and caches out of version control
         secrets   no private key, access key, Slack webhook or token-looking value in a file that would be committed (tests and docs are exempt: they use placeholders)
         eol       no CRLF in code, shell, YAML or SQL
Exit status 0 when every selected check passes. Lint, formatting and type checks are NOT part of this baseline: the repository has no formatter, linter or type-checker configuration, and adding one is a
decision (ruff / eslint / prettier / mypy) rather than a default."""
import ast
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", "backups", "certs", "ruleset", "expanded"}
SKIP_FILES_FOR_SECRETS = {".env"}


def walk(root=ROOT, exts=None, skip_dirs=SKIP_DIRS):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in skip_dirs]
        for f in files:
            if exts is None or f.endswith(exts):
                yield os.path.join(d, f)


def rel(p, root=ROOT):
    return os.path.relpath(p, root)


# ------------------------------------------------------------------ python / node / shell / data
def check_python(root=ROOT):
    bad = []
    for p in walk(root, (".py",)):
        try:
            ast.parse(open(p, encoding="utf-8").read(), p)
        except (SyntaxError, UnicodeDecodeError) as e:
            bad.append("%s: %s" % (rel(p, root), e))
    return bad


def _is_browser_module(p, root):
    return rel(p, root).startswith("frontend/public/")


def check_node(root=ROOT):
    node = shutil.which("node")
    if not node:
        return ["node is not installed: cannot check JavaScript"]
    bad = []
    tmp = tempfile.mkdtemp(prefix="ci-node-")
    try:
        for p in walk(root, (".js", ".cjs", ".mjs")):
            target = p
            if p.endswith(".js") and _is_browser_module(p, root):          # ES modules without a package.json type: check a copy named .mjs
                target = os.path.join(tmp, os.path.basename(p) + ".mjs")
                shutil.copyfile(p, target)
            r = subprocess.run([node, "--check", target], capture_output=True, text=True)
            if r.returncode:
                bad.append("%s: %s" % (rel(p, root), (r.stderr.strip().splitlines() or ["syntax error"])[-1][:200]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return bad


def check_shell(root=ROOT):
    bad = []
    for p in walk(root, (".sh",)):
        raw = open(p, "rb").read()
        if not raw.startswith(b"#!"):
            bad.append("%s: no shebang" % rel(p, root))
        if b"\r\n" in raw:
            bad.append("%s: CRLF line endings" % rel(p, root))
        r = subprocess.run(["bash", "-n", p], capture_output=True, text=True)
        if r.returncode:
            bad.append("%s: %s" % (rel(p, root), r.stderr.strip()[:200]))
    return bad


def check_data(root=ROOT):
    bad = []
    for p in walk(root, (".json",)):
        try:
            json.load(open(p, encoding="utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            bad.append("%s: %s" % (rel(p, root), e))
    try:
        import yaml
    except ImportError:
        return bad + ["PyYAML is not installed: YAML files were not checked (pip install pyyaml)"]
    for p in walk(root, (".yml", ".yaml")):
        try:
            list(yaml.safe_load_all(open(p, encoding="utf-8")))
        except Exception as e:
            bad.append("%s: %s" % (rel(p, root), str(e).splitlines()[0][:160]))
    return bad


# ------------------------------------------------------------------ migrations
def _statements(sql):
    sql = re.sub(r"--[^\n]*", "", sql)
    return [s.strip() for s in sql.split(";") if s.strip()]


def check_migrations(root=ROOT):
    d = os.path.join(root, "db", "clickhouse", "migrations")
    bad = []
    files = sorted(f for f in os.listdir(d) if f.endswith(".sql"))
    nums = []
    for f in files:
        m = re.match(r"^(\d{3})_[a-z0-9_]+\.sql$", f)
        if not m:
            bad.append("%s: a migration is named NNN_snake_case.sql" % f)
            continue
        nums.append(int(m.group(1)))
        for s in _statements(open(os.path.join(d, f)).read()):
            if re.match(r"CREATE\s+(TABLE|MATERIALIZED\s+VIEW|VIEW)\s+(?!IF NOT EXISTS)", s, re.I):
                bad.append("%s: CREATE without IF NOT EXISTS (a migration must be safe to re-run): %s" % (f, s[:70].replace("\n", " ")))
            if re.search(r"ADD\s+COLUMN\s+(?!IF NOT EXISTS)", s, re.I):
                bad.append("%s: ADD COLUMN without IF NOT EXISTS: %s" % (f, s[:70].replace("\n", " ")))
        if int(m.group(1)) >= 7 and not [r for r in os.listdir(os.path.join(root, "db", "clickhouse", "rollback")) if r.startswith(m.group(1) + "_")]:
            bad.append("%s: no rollback in db/clickhouse/rollback/ (every migration from 007 on has one)" % f)
    if nums and nums != list(range(1, len(nums) + 1)):
        bad.append("migration numbers are not 001..%03d without gaps or duplicates: %s" % (len(nums), nums))
    return bad


# ------------------------------------------------------------------ git hygiene and secrets
REQUIRED_IGNORES = [".env", "certs/", "*.key", "backups/", "node_modules/", "__pycache__/", ".pytest_cache/"]


def check_ignore(root=ROOT):
    try:
        lines = {l.strip() for l in open(os.path.join(root, ".gitignore"))}
    except OSError:
        return [".gitignore is missing"]
    return [".gitignore does not ignore %s" % x for x in REQUIRED_IGNORES if x not in lines]


SECRET_PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Slack incoming webhook", re.compile(r"https://hooks\.slack(?:-gov)?\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}")),
    ("credentials in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"<>$]{1,40}:[^/\s@'\"<>$]{6,}@[A-Za-z0-9.-]+")),
    ("secret assignment", re.compile(r"(?im)^\s*(?:export\s+)?(JWT_SECRET|AI_SERVICE_TOKEN|ADMIN_PASSWORD|ANALYST_PASSWORD|VIEWER_PASSWORD|CH_[A-Z_]*PASSWORD|INGEST_ADMIN_TOKEN|METRICS_TOKEN|NOTIFY_SLACK_WEBHOOK_URL)\s*[:=]\s*[\"']?([A-Za-z0-9+/_\-.]{12,})")),
]
PLACEHOLDER = re.compile(r"(?i)(changeme|replace|example|placeholder|your[-_]|<|\$\{|xxxx|\.\.\.|generated|secret_here|not[-_]?set)")
EXEMPT_PATHS = ("backend/tests/", "backend/api/test/", "frontend/test/", "docs/", "k8s/kavach/README.md", "k8s/PROMPT.md", "README.md", "scripts/ci_static.py")


def scan_text(text, path):
    """[(label, line_number)] of secret-looking values in `text`. Placeholders (REPLACE_ME, ${VAR}, <value>, example.org) are not secrets."""
    out = []
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if label == "secret assignment" and PLACEHOLDER.search(m.group(2)):
                continue
            if label != "private key" and PLACEHOLDER.search(val):
                continue
            out.append((label, text.count("\n", 0, m.start()) + 1))
    return out


def check_secrets(root=ROOT):
    bad = []
    for p in walk(root):
        r = rel(p, root)
        if os.path.basename(p) in SKIP_FILES_FOR_SECRETS or r.endswith((".pdf", ".png", ".gz", ".db")) or any(r.startswith(x) for x in EXEMPT_PATHS):
            continue
        try:
            raw = open(p, "rb").read(2_000_000)
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        for label, line in scan_text(raw.decode("utf-8", "replace"), r):
            bad.append("%s:%d: looks like a %s (the value is not printed)" % (r, line, label))
    return bad


def check_eol(root=ROOT):
    return ["%s: CRLF line endings" % rel(p, root) for p in walk(root, (".py", ".js", ".cjs", ".mjs", ".sh", ".yaml", ".yml", ".sql", ".json")) if b"\r\n" in open(p, "rb").read()]


CHECKS = {"python": check_python, "node": check_node, "shell": check_shell, "data": check_data, "migrations": check_migrations, "ignore": check_ignore, "secrets": check_secrets, "eol": check_eol}


def main(argv=None, root=ROOT, out=print):
    names = argv or list(CHECKS)
    unknown = [n for n in names if n not in CHECKS]
    if unknown:
        out("unknown check(s): %s (known: %s)" % (", ".join(unknown), ", ".join(CHECKS)))
        return 2
    failed = 0
    for n in names:
        problems = CHECKS[n](root)
        out("%-11s %s" % (n, "ok" if not problems else "%d problem(s)" % len(problems)))
        for p in problems:
            out("    " + p)
        failed += bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
