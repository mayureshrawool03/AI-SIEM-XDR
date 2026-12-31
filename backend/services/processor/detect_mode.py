"""Rollout switch for the Wazuh RULES (not the decoders, not the native sx-* rules, not threat-intel matching).

  WAZUH_RULES_ENABLED   true (default) | false
  AI_ONLY_ACKNOWLEDGED  must be true for WAZUH_RULES_ENABLED=false to take effect

Fail-safe by design: the rules are switched off ONLY when both variables say so. A typo, an unrecognised value, or WAZUH_RULES_ENABLED=false without the
acknowledgement keeps the rules ON and logs why, because silently losing the rule-based detections would leave the platform blind.
The Wazuh rule files on disk are never modified or removed by this switch. Decoders keep running either way (they produce the fields the AI detector reads)."""
import os

TRUE = ("1", "true", "yes", "on")
FALSE = ("0", "false", "no", "off")


def _flag(name, default, environ):
    v = (environ.get(name) or "").strip().lower()
    if not v:
        return default, None
    if v in TRUE:
        return True, None
    if v in FALSE:
        return False, None
    return default, "%s=%r is not a recognised boolean" % (name, v)


def rules_enabled(environ=None):
    """Returns (enabled, message). message is empty when nothing unusual happened."""
    environ = os.environ if environ is None else environ
    want, err = _flag("WAZUH_RULES_ENABLED", True, environ)
    if err:
        return True, err + ": Wazuh rules stay ON"
    if want:
        return True, ""
    ack, err = _flag("AI_ONLY_ACKNOWLEDGED", False, environ)
    if err:
        return True, err + ": Wazuh rules stay ON"
    if not ack:
        return True, ("WAZUH_RULES_ENABLED=false ignored: AI_ONLY_ACKNOWLEDGED=true is also required, after the shadow-mode evaluation has been reviewed "
                      "(docs/ai-detection.md). Wazuh rules stay ON")
    return False, ("Wazuh rule detection is DISABLED (AI-only operation acknowledged). Decoders, native sx-* rules and threat-intel matching still run. "
                   "If AI_DETECT_MODE is not 'alerts' on the ai service, no rule-style alerts are produced")
