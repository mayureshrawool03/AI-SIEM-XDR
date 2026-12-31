'use strict';
// Status of the configured local model, as the AI service reports it (GET /healthz). Used by the incident investigation page. Never throws: every failure is a stated state.
// (Moved here from the AI Analysis workspace route when that workspace was removed; this is its only remaining user.)
const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const aiEnabled = () => String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';
const EXPECTED_MODEL = 'qwen2.5:3b';

async function modelStatus() {
  if (!aiEnabled()) return { state: 'disabled', enabled: false, provider: 'Ollama (local)', model: '', expected_model: EXPECTED_MODEL, text: 'AI analysis is turned off on this server (AI_ENABLED=false).' };
  try {
    const r = await fetch(GW() + '/healthz', { signal: AbortSignal.timeout(4000) }); const j = await r.json();
    const base = { enabled: j.enabled !== false, provider: 'Ollama (local)', model: j.model || '', model_digest: String(j.model_digest || '').slice(0, 16), expected_model: EXPECTED_MODEL, matches_default: (j.model || '') === EXPECTED_MODEL };
    if (j.enabled === false) return { ...base, state: 'disabled', text: 'AI analysis is turned off on this server.' };
    if (!j.ollama_reachable) return { ...base, state: 'offline', text: 'The AI service is running, but it cannot reach the Ollama model server.' };
    if (!j.model_available) return { ...base, state: 'model_missing', text: `Ollama is reachable, but the model "${j.model}" is not installed there.` };
    return { ...base, state: 'ready', text: base.matches_default ? `Ready: ${j.model} on a local Ollama server.` : `Ready, but the model is "${j.model}", not the project default ${EXPECTED_MODEL}.` };
  } catch { return { state: 'unreachable', enabled: true, provider: 'Ollama (local)', model: '', expected_model: EXPECTED_MODEL, text: 'The AI service could not be reached.' }; }
}
module.exports = { modelStatus };
