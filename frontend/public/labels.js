// One way of showing severity, confidence, mapping, status and time on the MITRE, OWASP, remediation and integrity pages.
import { h, ftime } from './lib.js';

export const badge = (tone, text, title) => h('span', { class: 'badge ' + tone, title: title || null }, text);
export const sevBadge = (s) => (s ? badge('b-' + s, s) : badge('b-muted', 'severity not rated'));
export const confidenceTag = (c) => h('span', { class: 'tag', title: 'Confidence in the mapping or match, not a probability of harm' }, c ? 'confidence ' + c : 'confidence not rated');
export const REL = { direct: ['b-low', 'Direct', 'The record itself carries this classification. That does not prove an attack happened or succeeded.'], inferred: ['rc-hypo', 'Inferred', 'The classification is derived from linked or indirect evidence and could be wrong.'], unmapped: ['b-muted', 'Unmapped', 'Nothing supports a classification.'] };
export const relBadge = (r) => { const x = REL[r] || REL.unmapped; return badge(x[0], x[1], x[2]); };
export const statusBadge = (s, open) => badge(open ? 'b-medium' : 'b-muted', String(s || 'unknown').replace(/_/g, ' '));
export const when = (iso) => (iso ? ftime(iso) : 'Not recorded');
export const muted = (...t) => h('div', { class: 'muted small' }, ...t);
export const card = (title, ...kids) => h('div', { class: 'panel' }, h('h3', {}, title), h('div', {}, ...kids));
export const listOf = (items, none) => (items.length ? h('ul', { class: 'rc-list' }, items.map((x) => h('li', {}, x))) : muted(none));
export const hostTag = (x, link) => (x.id ? h('a', { href: link('#/assets?asset=' + encodeURIComponent(x.id)), class: 'tag' }, x.name) : h('span', { class: 'tag', title: 'Not a monitored host' }, x.name));
