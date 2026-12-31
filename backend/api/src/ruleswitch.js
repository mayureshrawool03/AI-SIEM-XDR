'use strict';
// Are the Wazuh RULES running? The processor decides from WAZUH_RULES_ENABLED and AI_ONLY_ACKNOWLEDGED (services/processor/detect_mode.py). The API is given the
// same two settings and reads them the same way, so MITRE coverage and OWASP results never count rules that are switched off. Pure; tested in test/ruleswitch.test.cjs.
const TRUE = ['1', 'true', 'yes', 'on'];
const FALSE = ['0', 'false', 'no', 'off'];
const flag = (raw, dflt) => { const v = String(raw || '').trim().toLowerCase(); if (!v) return { value: dflt }; if (TRUE.includes(v)) return { value: true }; return FALSE.includes(v) ? { value: false } : { value: dflt, bad: true }; };

const NOTE = {
  on: 'Wazuh rules are on, according to these settings on the API service. They must be the same on the processor.',
  off: 'Wazuh rules are switched off: they are not counted as detections. Older alerts they raised are still shown.',
  unconfirmed: 'Not confirmed that the Wazuh rules are running: the API service was not given WAZUH_RULES_ENABLED. They are counted as running; if the processor has them switched off, results are overstated.',
};
/** -> { state: 'on' | 'off' | 'unconfirmed', note }. Off needs BOTH settings to say so; anything unclear keeps the rules on, exactly as in the processor */
function wazuhRulesState(env = process.env) {
  const out = (state) => ({ state, note: NOTE[state] });
  if (!String(env.WAZUH_RULES_ENABLED || '').trim() && !String(env.AI_ONLY_ACKNOWLEDGED || '').trim()) return out('unconfirmed');
  const want = flag(env.WAZUH_RULES_ENABLED, true);
  if (want.bad || want.value) return out('on');
  const ack = flag(env.AI_ONLY_ACKNOWLEDGED, false);
  return out(ack.bad || !ack.value ? 'on' : 'off');
}
module.exports = { wazuhRulesState, NOTE, TRUE, FALSE };
