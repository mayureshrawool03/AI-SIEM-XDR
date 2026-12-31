"""Prometheus text exposition (format 0.0.4) for the Python services (docs/metrics.md). No dependencies.

Rules shared by every service:
  * the endpoint is OFF unless METRICS_TOKEN (16+ characters) is set, and then needs `Authorization: Bearer <token>`; the answer when off is the same 404 as for any unknown path;
  * only counts, gauges and timings: no host names, addresses, user names or record content;
  * values that are not numbers are skipped, so a status document can be passed through `flatten` safely."""
import hashlib
import hmac
import re

_NAME = re.compile(r"[^a-zA-Z0-9_]")


def enabled(token):
    return len(token or "") >= 16


def authorised(header, token):
    """Constant-time check of 'Bearer <token>'; False when metrics are disabled."""
    if not enabled(token):
        return False
    m = re.match(r"^Bearer (.+)$", header or "")
    if not m:
        return False
    return hmac.compare_digest(hashlib.sha256(m.group(1).encode()).digest(), hashlib.sha256(token.encode()).digest())


def esc(v):
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def metric_name(*parts):
    return _NAME.sub("_", "_".join(p for p in parts if p)).strip("_").lower()


def fmt(name, value, labels=None):
    lab = "{" + ",".join('%s="%s"' % (k, esc(v)) for k, v in sorted((labels or {}).items())) + "}" if labels else ""
    return "%s%s %s" % (name, lab, repr(float(value)) if isinstance(value, float) else int(value))


def render(groups):
    """groups: [(name, type, help, [(labels_dict_or_None, number), ...])] -> exposition text."""
    out = []
    for name, typ, help_, samples in groups:
        samples = [(l, v) for l, v in samples if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if not samples:
            continue
        out.append("# HELP %s %s" % (name, help_))
        out.append("# TYPE %s %s" % (name, typ))
        out += [fmt(name, v, l) for l, v in samples]
    return "\n".join(out) + "\n"


def flatten(prefix, obj, skip=(), depth=0):
    """Numeric leaves of a nested status dict as [(metric_name, value)]; booleans become 0/1; strings, lists and anything under `skip` are ignored."""
    out = []
    if depth > 4 or not isinstance(obj, dict):
        return out
    for k, v in obj.items():
        if k in skip:
            continue
        name = metric_name(prefix, k)
        if isinstance(v, bool):
            out.append((name, 1 if v else 0))
        elif isinstance(v, (int, float)):
            out.append((name, v))
        elif isinstance(v, dict):
            out += flatten(name, v, skip, depth + 1)
    return out
