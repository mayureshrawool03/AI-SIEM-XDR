'use strict';
// Guided remediation (docs/guided-remediation.md): turns ONE stored vulnerability finding and what is known about its host into verified facts, ordered steps and citations. Pure.
//  * A "verified" line restates a stored record. A "general" line is standard practice written here, and is labelled as such. Nothing else is added.
//  * A patch version is only the feed's fixed version for this finding. A link is only a reference stored with the finding or its advisory. None is built from the CVE id.
//  * A command is standard syntax of the package manager that reported the package, shown only when the package name is safe to write; it is never run by this platform.
const M = require('../recommend/model');
const { dpkgCmp, rpmCmp } = require('../vercmp');
const { clip, plural, utcText } = M;

const PSEUDO = /^(windows-os|macos-os)$/i;
const SAFE_NAME = /^[A-Za-z0-9@][A-Za-z0-9+._@/:-]{0,100}$/;
const SAFE_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+~:_-]{0,60}$/;
const MANAGER = {
  dpkg: { label: 'Debian/Ubuntu package (dpkg)', check: (p) => `dpkg-query -W -f='\${Package} \${Version}\\n' ${p}`, fix: (p) => `sudo apt-get update && sudo apt-get install --only-upgrade ${p}`, note: 'apt installs the candidate from your configured repositories: confirm that the candidate includes the fixed version before accepting.' },
  rpm: { label: 'RPM package', check: (p) => `rpm -q ${p}`, fix: (p) => `sudo dnf upgrade ${p}`, note: 'On systems without dnf use the distribution\'s own tool. Confirm that the offered version includes the fix.' },
  apk: { label: 'Alpine package (apk)', check: (p) => `apk info -v ${p}`, fix: (p) => `sudo apk update && sudo apk upgrade ${p}`, note: 'Confirm that the offered version includes the fix.' },
  pip: { label: 'Python package (pip)', check: (p) => `python3 -m pip show ${p}`, fix: (p, v) => (v ? `python3 -m pip install --upgrade "${p}==${v}"` : ''), note: 'The platform does not know which Python environment uses this package: run it in the right one and update the project\'s requirements.' },
  npm: { label: 'Node package (npm, global)', check: (p) => `npm ls -g ${p}`, fix: (p, v) => (v ? `npm install -g ${p}@${v}` : ''), note: 'Only globally installed packages are reported. A project dependency must be updated in its own repository.' },
};
// which operating systems each package manager's syntax is right for. A command is shown only when the host inventory names one of them
const OS_FOR = { dpkg: /ubuntu|debian/i, rpm: /red ?hat|rhel|centos|rocky|alma|oracle linux|amazon linux|fedora/i, apk: /alpine/i, pip: /./, npm: /./ };
const osFits = (manager, osName) => !!osName && !!OS_FOR[manager] && OS_FOR[manager].test(osName);
// shown before a package-manager upgrade, which installs whatever the repositories offer and not necessarily the listed version
const CANDIDATE = { dpkg: (p) => `sudo apt-get update && apt-cache policy ${p}`, rpm: (p) => `dnf --showduplicates list ${p}`, apk: (p) => `sudo apk update && apk policy ${p}` };
const COMMAND_LABEL = 'Standard package-manager syntax, not taken from the advisory. Review it and run it yourself; KAVACH runs nothing.';
const OFFICIAL = [[/(^|\.)ubuntu\.com$/, 'Ubuntu security advisory'], [/(^|\.)debian\.org$/, 'Debian security tracker'], [/(^|\.)redhat\.com$/, 'Red Hat advisory'], [/(^|\.)almalinux\.org$/, 'AlmaLinux advisory'], [/(^|\.)rockylinux\.org$/, 'Rocky Linux advisory'],
  [/(^|\.)alpinelinux\.org$/, 'Alpine advisory'], [/^msrc\.microsoft\.com$|^support\.microsoft\.com$/, 'Microsoft advisory'], [/(^|\.)apple\.com$/, 'Apple advisory'], [/^nginx\.org$/, 'nginx security advisories (vendor)'], [/^httpd\.apache\.org$/, 'Apache HTTP Server security reports (vendor)'], [/^(www\.)?openssl\.org$/, 'OpenSSL security advisory (vendor)'], [/(^|\.)suse\.com$/, 'SUSE security advisory'], [/^nvd\.nist\.gov$/, 'NIST National Vulnerability Database'], [/(^|\.)cve\.org$|^cve\.mitre\.org$/, 'CVE record']];
/** stored reference URLs -> citations: https only, deduplicated, with the publisher named only when the domain is a known advisory source */
function citations(refs) {
  const seen = new Set(); const out = [];
  for (const raw of refs || []) {
    let u; try { u = new URL(String(raw)); } catch { continue; }
    if (u.protocol !== 'https:' || u.username || u.password || seen.has(u.href) || u.href.length > 400) continue;
    seen.add(u.href); const known = OFFICIAL.find(([re]) => re.test(u.hostname));
    const advisory = u.hostname === 'github.com' && /^\/(advisories\/|[^/]+\/[^/]+\/security\/advisories\/)/.test(u.pathname);
    out.push({ url: u.href, host: u.hostname, authoritative: !!known || advisory, label: known ? known[1] : advisory ? 'GitHub security advisory' : 'Reference listed by the feed' });
  }
  return out.sort((a, b) => Number(b.authoritative) - Number(a.authoritative)).slice(0, 12);
}

const STALE_H = 24;
const ageHours = (iso, now) => (iso ? (now - Date.parse(iso)) / 3600000 : null);
/** does the latest inventory still list the version the finding recorded? */
function inventoryCheck(finding, inventory, now) {
  if (finding.scope === 'image') return { state: 'image', text: 'This finding is about a container image. The image inventory is not re-checked here.' };
  if (!inventory || inventory.unavailable) return { state: 'unavailable', text: 'The latest software inventory could not be read.' };
  if (!inventory.scan_ts) return { state: 'none', text: 'No software inventory is stored for this host, so the installed version cannot be confirmed.' };
  const old = ageHours(inventory.scan_ts, now) > STALE_H;
  const versions = inventory.versions || [];
  if (!versions.length) return { state: old ? 'stale' : 'gone', text: `The latest inventory (${utcText(inventory.scan_ts)}) does not list this package.${old ? ' That inventory is more than 24 hours old.' : ' The finding closes when a scan no longer detects it.'}` };
  const same = versions.includes(finding.installed);
  return { state: old ? 'stale' : same ? 'confirmed' : 'changed', text: `The latest inventory (${utcText(inventory.scan_ts)}) lists version ${versions.map((v) => clip(v, 60)).join(', ')}${same ? ', the version in this finding' : `; the finding recorded ${clip(finding.installed, 60)}`}.${old ? ' That inventory is more than 24 hours old.' : ''}` };
}

/** is the installed version at or above the fixed one? Only for dpkg and rpm, whose ordering rules the platform implements; otherwise null (not decided) */
function reachesFix(source, installed, fixed) {
  if (!installed || !fixed) return null;
  const cmp = source === 'dpkg' ? dpkgCmp : source === 'rpm' ? rpmCmp : null;
  try { return cmp ? cmp(installed, fixed) >= 0 : null; } catch { return null; }
}

/** input: { finding, asset, attributes, inventory: { scan_ts, versions, source, unavailable }, listeners: { state, rows }, samePackage: [], sameCve: [], advisories: { state, rows }, blast, now } */
function plan(input) {
  const { finding: f, asset = {}, attributes = {}, inventory = {}, listeners = { state: 'unavailable', rows: [] }, samePackage = [], sameCve = [], advisories = { state: 'unavailable', rows: [] }, now = Date.now() } = input;
  const facts = []; const fact = (label, value, source) => { facts.push({ ref: 'E' + (facts.length + 1), label, value: clip(value, 300), source }); return facts[facts.length - 1].ref; };
  const unknown = [];
  const host = asset.hostname || f.hostname || f.asset_id; const image = f.scope === 'image'; const pseudo = PSEUDO.test(f.package);
  fact('Vulnerability', f.cve_id, 'vulnerability finding');
  fact('Severity in the feed', `${f.severity}${Number(f.cvss) > 0 ? `, CVSS ${Number(f.cvss).toFixed(1)}` : ', no CVSS score recorded'}`, 'vulnerability finding');
  if (f.description) fact('Description from the feed', f.description, 'vulnerability finding'); else unknown.push('The feed has no description for this finding.');
  fact(image ? 'Affected container image' : 'Affected host', image ? `${f.image} on ${host}` : host, 'vulnerability finding');
  if (asset.os_name) fact('Operating system', `${asset.os_name} ${asset.os_version || ''}`.trim(), 'host inventory'); else unknown.push('The operating system of the host is not recorded.');
  fact('Component and installed version', `${f.package} ${f.installed}`, 'vulnerability finding');
  const manager = MANAGER[inventory.source] ? inventory.source : '';
  if (manager) fact('Installed by', MANAGER[manager].label, 'software inventory'); else if (!image && !pseudo) unknown.push('Which package manager installed the component is not recorded.');
  fact('Fixed version listed by the feed', f.fixed_version || 'none listed', 'vulnerability feed');
  const check = inventoryCheck(f, inventory, now); fact('Latest inventory check', check.text, 'software inventory');
  fact('Finding status', `${String(f.status).replace(/_/g, ' ')}; first seen ${utcText(f.first_seen)}, last detected ${utcText(f.last_seen)}`, 'vulnerability finding');
  fact('Known exploitation', Number(f.exploit_known) ? 'the feed marks it as exploited in real attacks' : 'the feed does not mark it as known exploited (this is not evidence that no exploit exists)', 'vulnerability feed');
  if (attributes.criticality) fact('Host criticality', attributes.criticality, 'asset attributes'); else unknown.push('Business criticality is not set for this host.');
  if (attributes.environment) fact('Environment', attributes.environment, 'asset attributes'); else unknown.push('The environment (for example production) is not set for this host.');

  // exposure: only what the latest snapshot shows, matched by name
  const mine = (listeners.rows || []).filter((l) => String(l.process || '').toLowerCase() === String(f.package).toLowerCase());
  let exposure;
  if (image) exposure = { state: 'unknown', text: 'Whether containers from this image are running and reachable is not established here.' };
  else if (listeners.state !== 'ok') exposure = { state: 'unknown', text: listeners.state === 'none' ? 'No process and network snapshot from this host in the last 24 hours, so listening services are unknown.' : 'The listening-port data could not be read.' };
  else if (mine.length) exposure = { state: 'name_match', text: `A process named "${clip(f.package, 60)}" is listening on ${[...new Set(mine.map((l) => `${l.port}/${l.proto} (${l.ip || 'all addresses'})`))].slice(0, 6).join(', ')}. The match is by process name only; reachability through firewalls is not known.` };
  else exposure = { state: 'no_name_match', text: 'No listening process has the same name as the package in the latest snapshot. This does not show that the component is unused or unreachable: many packages are libraries or run under another name.' };
  fact('Exposure evidence', exposure.text, 'network snapshot');
  unknown.push('Whether the vulnerable code is used or reachable is not tested by the platform.', 'Firewall rules and application dependencies are not collected.');
  if (samePackage.length) fact('Other open findings for this component on this host', `${plural(samePackage.length, 'finding')}: ${samePackage.slice(0, 6).map((x) => `${x.cve_id}${x.fixed_version ? ' fixed in ' + x.fixed_version : ' (no fix listed)'}`).join('; ')}`, 'vulnerability findings');
  if (sameCve.length) fact('Other assets with this vulnerability', `${plural(sameCve.length, 'open finding')} on: ${[...new Set(sameCve.map((x) => x.hostname || x.asset_id))].slice(0, 8).join(', ')}`, 'vulnerability findings');

  const cite = citations([...(f.refs || []), ...(advisories.rows || []).flatMap((a) => a.refs || [])]);
  if (!cite.length) unknown.push('No advisory link is stored for this finding. Find the vendor advisory by the vulnerability id before acting.');
  if (advisories.state !== 'ok') unknown.push('The advisory records in the feed could not be read.');

  // patch: only the feed's fixed version
  const reached = reachesFix(inventory.source, (inventory.versions || [])[0], f.fixed_version);
  const patch = !f.fixed_version ? { state: 'not_listed', version: '' } : check.state === 'changed' && reached ? { state: 'may_be_fixed', version: f.fixed_version } : { state: 'listed', version: f.fixed_version };

  const cmd = (text, note) => (text ? { command: text, command_note: `${COMMAND_LABEL}${note ? ' ' + note : ''}` } : {});
  const osOk = osFits(manager, asset.os_name);
  const named = manager && osOk && SAFE_NAME.test(f.package) && !image && !pseudo;
  const current = check.state === 'confirmed';                       // a change command needs the installed version confirmed by a current inventory
  if (manager && !image && !pseudo && !osOk) unknown.push(asset.os_name ? `The recorded operating system (${asset.os_name}) does not match the package manager, so no command is shown.` : 'No command is shown because the operating system is not recorded.');
  const v = SAFE_VERSION.test(f.fixed_version || '') ? f.fixed_version : '';
  const item = (basis, text, refs = [], extra = {}) => ({ basis, text, refs, ...extra });
  const ref = (label) => (facts.find((x) => x.label === label) || {}).ref;
  const steps = [];
  steps.push({ id: 'validate', title: 'Validate the affected component and version', items: [
    item('verified', check.text, [ref('Latest inventory check')]),
    item('general', image ? 'Confirm which image digest is deployed and that it contains this version.' : pseudo ? 'Confirm the operating system build on the host with the vendor\'s own tool.' : 'Confirm the installed version on the host itself before planning a change.', [ref('Component and installed version')], named ? cmd(MANAGER[manager].check(f.package), 'This command only reads.') : {})] });
  steps.push({ id: 'assess', title: 'Assess exposure and operational impact', items: [
    item('verified', exposure.text, [ref('Exposure evidence')]),
    ...(sameCve.length ? [item('verified', `${plural(sameCve.length, 'other open finding')} for this vulnerability exist: plan them together.`, [ref('Other assets with this vulnerability')])] : []),
    item('general', 'Ask the service owner what depends on this component, when it can be restarted, and what an outage would affect. The platform does not collect this.')] });
  const patchItems = [];
  if (patch.state === 'not_listed') patchItems.push(item('verified', 'The feed lists no fixed version for this finding. Do not guess one: check the vendor advisory for a fix or an approved configuration change.', [ref('Fixed version listed by the feed')]));
  else patchItems.push(item('verified', `The feed lists ${f.fixed_version} as the fixed version.${patch.state === 'may_be_fixed' ? ' The latest inventory shows a version at or above it, but the finding has not closed: confirm on the host and wait for the next scan.' : ' Use a vendor-supported package that includes this fix.'}`, [ref('Fixed version listed by the feed')]));
  if (image) patchItems.push(item('general', 'Rebuild the image from a base and packages that include the fix, then redeploy. Do not patch a running container.'));
  else if (pseudo) patchItems.push(item('general', 'Install the operating system update through the vendor\'s supported update service (Windows Update or your management tool, or macOS Software Update).'));
  else if (named && current && v && patch.state === 'listed') {
    if (CANDIDATE[manager]) patchItems.push(item('general', `First check that the version your repositories offer includes the fix (${v} or a later one supported for this release).`, [], cmd(CANDIDATE[manager](f.package), 'This does not install anything.')));
    patchItems.push(item('general', `Install the update through the host's package manager from a trusted repository.`, [], cmd(MANAGER[manager].fix(f.package, v), MANAGER[manager].note)));
  } else if (patch.state === 'listed') patchItems.push(item('general', `Update through the supported package source for this component. No change command is shown because ${!manager ? 'the way it was installed is not recorded' : !osOk ? 'the operating system is not verified for that package manager' : !current ? 'a current inventory does not confirm the installed version' : 'the fixed version cannot be safely written into a command'}.`));
  steps.push({ id: 'patch', title: 'Apply a vendor-supported patch or a safe configuration change', items: patchItems });
  steps.push({ id: 'plan', title: 'Prerequisites, likely impact and rollback', items: [
    item('general', 'Before changing: take a backup or snapshot, record the current version, test the update on a similar non-production host, and agree a maintenance window.', [ref('Component and installed version')]),
    item('general', 'Likely impact: services that load the component may need a restart; behaviour or configuration defaults can change between versions. The platform cannot tell which services those are.'),
    item('general', `Rollback: keep the previous version ${clip(f.installed, 60)} or a snapshot available. A downgrade restores the vulnerability and may not be offered by the repository.`, [ref('Component and installed version')])] });
  steps.push({ id: 'verify', title: 'Verify the fix with new evidence', items: [
    item('general', 'Confirm the version on the host, restart what loads the component, and check that the service works.', [], named ? cmd(MANAGER[manager].check(f.package), 'This command only reads.') : {}),
    item('verified', 'The platform shows this finding as resolved when a later inventory scan of this host no longer detects it (or, for an image, a later image scan). Marking a status by hand is not verification.', [ref('Finding status')])] });

  // temporary mitigations are shown only when an authoritative source supplies them. None is stored for a vulnerability, so none is invented
  const alternatives = [];
  const mitigation_note = 'No temporary mitigation from an authoritative source is stored for this vulnerability, so none is suggested. Check the vendor advisory; only a workaround it describes should be relied on.';

  return { facts, unknown: [...new Set(unknown)], steps, alternatives, mitigation_note, citations: cite, patch, inventory_check: check, exposure,
    explanation: `${f.cve_id} affects ${clip(f.package, 80)} ${clip(f.installed, 60)} ${image ? `in the image ${clip(f.image, 120)}` : `on ${clip(host, 80)}`}. The feed rates it ${f.severity}.` };
}

module.exports = { osFits, plan, citations, inventoryCheck, reachesFix, MANAGER, COMMAND_LABEL, SAFE_NAME };
