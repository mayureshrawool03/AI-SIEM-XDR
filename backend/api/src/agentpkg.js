'use strict';
// Approved agent packages and the host-side commands for them (docs/agent-deployment.md). Pure functions over a manifest, so they are tested without files or a network.
//
// Trust model: the package list is a JSON manifest the operator controls (AGENT_PACKAGES_FILE). A package is OFFERED only if
//   * its url is https, on the configured package host (AGENT_PACKAGE_BASE_URL), with no credentials, query or fragment,
//   * it carries a 64-hex SHA-256 and a size,
//   * its channel is allowed (AGENT_DEPLOY_CHANNELS), and
//   * when signatures are required (default), an Ed25519 signature over the entry verifies against the pinned public key (AGENT_SIGNING_PUBLIC_KEY / _FILE).
// The command given to the host downloads over TLS and refuses to continue unless the SHA-256 matches. The private signing key is never on this server.
// Nothing here executes anything on a host.
const crypto = require('crypto');
const fs = require('fs');

const PLATFORMS = {
  linux: { title: 'Linux', archs: ['x86_64', 'aarch64', 'armv7l'], archive: 'tar.gz', installer: 'install.sh', uninstall: 'uninstall.sh', service: 'systemd (or SysV on older hosts)',
    privileges: ['Run the command with sudo (root). Installing the service, its user and /opt, /etc and /var/lib needs it.', 'The service itself runs as the unprivileged user "siem-agent" with only CAP_DAC_READ_SEARCH (read access to logs and monitored files).'],
    prerequisites: ['sudo / root on the host', 'Python 3.8+ (Python 2.7.9+ works for logs and file monitoring but is end-of-life; the preflight reports which applies)', 'curl and tar', 'systemd, or SysV init on older hosts', 'about 100 MB free disk', 'outbound TCP to the ingest server over TLS (default port 8482)'],
    installs: ['/opt/siem-agent/siem_agent.py (the agent, one Python file)', '/etc/siem-agent/config.json and ca.pem (the server CA certificate)', '/var/lib/siem-agent (state, spool, identity key: mode 0700)', 'a systemd unit "siem-agent" running as user "siem-agent", started at boot'] },
  macos: { title: 'macOS', archs: ['arm64', 'x86_64'], archive: 'tar.gz', installer: 'install-macos.sh', uninstall: 'uninstall-macos.sh', service: 'launchd',
    privileges: ['Run the command with sudo (root).', 'The agent runs as root under launchd: reading the unified log (log show), every process\'s sockets (lsof) and protected files needs it. Full Disk Access for the Python in use may be needed for protected file-integrity paths.'],
    prerequisites: ['sudo / root on the host', 'Python 3.8+ (Xcode Command Line Tools, python.org or Homebrew)', 'curl, tar and shasum (built in)', 'about 100 MB free disk', 'outbound TCP to the ingest server over TLS (default port 8482)'],
    installs: ['/opt/siem-agent/siem_agent.py', '/etc/siem-agent/config.json and ca.pem', '/var/lib/siem-agent (mode 0700)', '/Library/LaunchDaemons/com.siem.agent.plist (runs as root, started at boot)'] },
  windows: { title: 'Windows', archs: ['amd64'], archive: 'zip', installer: 'install-windows.ps1', uninstall: 'uninstall-windows.ps1', service: 'scheduled task (SYSTEM)',
    privileges: ['Run in an elevated PowerShell (Run as administrator).', 'The agent runs as SYSTEM: reading the Security event log and every process\'s details needs it.'],
    prerequisites: ['administrator rights on the host', 'Python 3.8+ already installed (the Microsoft Store stub is not usable)', 'PowerShell 5.1+', 'about 100 MB free disk', 'outbound TCP to the ingest server over TLS (default port 8482)'],
    installs: ['%ProgramFiles%\\SiemAgent\\siem_agent.py', '%ProgramData%\\SiemAgent (config, state, spool, log; ACL limited to SYSTEM and Administrators)', 'a scheduled task "SiemAgent" running as SYSTEM, started at boot'] },
};
const MODES = { check: { title: 'Prerequisite check', desc: 'Runs the preflight on the host and reports the result. Installs nothing and changes nothing on the host.' },
  install: { title: 'Install', desc: 'Runs the preflight, verifies the package, installs the agent and enrolls it. Succeeds only when the agent checks in.' } };
const VERSION_RX = /^[0-9A-Za-z.+_-]{1,32}$/;
const SHA_RX = /^[0-9a-f]{64}$/;
const ID_RX = /^[a-z0-9_-]{1,32}$/;
const DEP_RX = /^dp-[0-9a-f]{12}$/;
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

const intEnv = (e, k, d, lo, hi) => { const v = parseInt(e[k] || '', 10); return Number.isFinite(v) ? Math.min(Math.max(v, lo), hi) : d; };
function config(env = process.env, read = (p) => fs.readFileSync(p, 'utf8')) {
  const warnings = []; let manifest = null; let pub = String(env.AGENT_SIGNING_PUBLIC_KEY || '').replace(/\\n/g, '\n').trim();
  if (!pub && env.AGENT_SIGNING_PUBLIC_KEY_FILE) { try { pub = read(env.AGENT_SIGNING_PUBLIC_KEY_FILE).trim(); } catch { warnings.push('the signing public key file could not be read'); } }
  const file = env.AGENT_PACKAGES_FILE || '/etc/siem/agent-packages.json';
  try { manifest = JSON.parse(read(file)); } catch (e) { warnings.push(e && e.code === 'ENOENT' ? `no package manifest at ${file}` : 'the package manifest could not be read or is not valid JSON'); }
  const base = String(env.AGENT_PACKAGE_BASE_URL || '').trim();
  return {
    manifest, warnings, publicKey: pub || null, requireSignature: String(env.AGENT_REQUIRE_SIGNATURE || 'true').toLowerCase() !== 'false', packageBase: base.replace(/\/*$/, '/'), packageBaseSet: !!base,
    serverUrl: String(env.AGENT_PUBLIC_URL || '').trim().replace(/\/$/, ''), channels: String(env.AGENT_DEPLOY_CHANNELS || 'stable').split(',').map((x) => x.trim()).filter(Boolean),
    tokenTtlMin: intEnv(env, 'AGENT_DEPLOY_TOKEN_TTL_MIN', 30, 5, 240), checkinTimeoutMin: intEnv(env, 'AGENT_DEPLOY_CHECKIN_TIMEOUT_MIN', 15, 5, 120), stallMin: intEnv(env, 'AGENT_DEPLOY_STALL_MIN', 15, 5, 120),
    enabled: String(env.AGENT_DEPLOY_ENABLED || 'true').toLowerCase() !== 'false',
  };
}

const signedText = (e) => ['siem-agent-package', e.version, e.channel, e.platform, e.sha256, String(e.size), e.file].join('\n') + '\n';
function verifySignature(entry, publicKeyPem) {
  if (!publicKeyPem) return { ok: false, reason: 'no signing public key is configured' };
  if (typeof entry.signature !== 'string' || !/^[A-Za-z0-9+/=]{80,100}$/.test(entry.signature)) return { ok: false, reason: 'the package has no valid signature' };
  try {
    const ok = crypto.verify(null, Buffer.from(signedText(entry)), crypto.createPublicKey(publicKeyPem), Buffer.from(entry.signature, 'base64'));
    return ok ? { ok: true } : { ok: false, reason: 'the signature does not match the package details' };
  } catch { return { ok: false, reason: 'the signature could not be verified (bad public key or signature)' }; }
}
function urlProblem(u, cfg) {
  let x; try { x = new URL(u); } catch { return 'the package url is not a valid url'; }
  if (x.protocol !== 'https:') return 'the package url is not https';
  if (x.username || x.password) return 'the package url contains credentials';
  if (x.search || x.hash) return 'the package url must not carry a query or fragment';
  if (!/^[A-Za-z0-9._~:/%+-]+$/.test(x.pathname + x.host)) return 'the package url contains unusual characters';
  if (!cfg.packageBaseSet) return 'AGENT_PACKAGE_BASE_URL is not set, so no package source is trusted';
  if (!u.startsWith(cfg.packageBase)) return 'the package url is not on the configured package source';
  return '';
}
// every manifest entry -> {...safe fields, approved, reason}. Nothing from an unapproved entry is ever used in a command.
function catalog(cfg) {
  const m = cfg.manifest; if (!m || !Array.isArray(m.packages)) return { packages: [], profiles: {}, problems: cfg.warnings.concat(m ? ['the manifest has no "packages" list'] : []) };
  const profiles = {}; for (const [id, p] of Object.entries(m.profiles && typeof m.profiles === 'object' ? m.profiles : {})) if (ID_RX.test(id) && p && typeof p === 'object') profiles[id] = { title: String(p.title || id).slice(0, 60), description: String(p.description || '').slice(0, 240) };
  if (!hasOwn(profiles, 'default')) profiles.default = { title: 'Default', description: 'The agent\'s built-in defaults for the platform.' };
  const out = [];
  for (const e of m.packages.slice(0, 200)) {
    const r = { version: String(e && e.version || '').slice(0, 32), channel: String(e && e.channel || '').slice(0, 16), platform: String(e && e.platform || ''), archs: Array.isArray(e && e.arch) ? e.arch.map(String) : [], sha256: String(e && e.sha256 || ''), size: Number(e && e.size) || 0,
      file: String(e && e.file || '').slice(0, 120), url: String(e && e.url || ''), profiles: Array.isArray(e && e.profiles) ? e.profiles.filter((p) => ID_RX.test(String(p))).map(String) : ['default'], min_python: String(e && e.min_python || '').slice(0, 8), signed: false, approved: false, reason: '' };
    const bad = !e || typeof e !== 'object' ? 'malformed entry' : !VERSION_RX.test(r.version) ? 'invalid version' : !hasOwn(PLATFORMS, r.platform) ? 'unsupported platform' : !r.archs.length || r.archs.some((a) => !PLATFORMS[r.platform].archs.includes(a)) ? 'unsupported architecture list'
      : !SHA_RX.test(r.sha256) ? 'the SHA-256 is missing or malformed' : !(r.size > 0 && r.size < 2 ** 31) ? 'the size is missing' : !/^[A-Za-z0-9._-]{1,120}$/.test(r.file) ? 'invalid file name' : !cfg.channels.includes(r.channel) ? `channel "${r.channel}" is not allowed (allowed: ${cfg.channels.join(', ')})` : urlProblem(r.url, cfg);
    if (bad) { r.reason = bad; out.push(r); continue; }
    r.profiles = r.profiles.filter((p) => hasOwn(profiles, p)); if (!r.profiles.length) r.profiles = ['default'];
    if (cfg.requireSignature) { const v = verifySignature(e, cfg.publicKey); if (!v.ok) { r.reason = v.reason; out.push(r); continue; } r.signed = true; }
    r.approved = true; out.push(r);
  }
  return { packages: out, profiles, problems: cfg.warnings.slice() };
}

// ---- detected facts about an existing host (from the host inventory) -> platform and warnings
function platformOf(osName) { const n = String(osName || '').toLowerCase(); return n.includes('windows') ? 'windows' : /mac|darwin/.test(n) ? 'macos' : n ? 'linux' : ''; }
function plan(cfg, cat, req, host, now = Date.now()) {
  const blockers = [], warnings = []; const plat = hasOwn(PLATFORMS, req.platform) ? PLATFORMS[req.platform] : null;
  if (!cfg.enabled) blockers.push('Agent deployment is switched off on this server (AGENT_DEPLOY_ENABLED=false).');
  if (!cfg.serverUrl) blockers.push('AGENT_PUBLIC_URL is not set: the host would not know which server to enroll with.');
  if (!plat) blockers.push(`Unsupported platform "${String(req.platform).slice(0, 20)}". Supported: ${Object.keys(PLATFORMS).join(', ')}.`);
  else if (!plat.archs.includes(req.arch)) blockers.push(`Unsupported architecture "${String(req.arch).slice(0, 20)}" for ${plat.title}. Supported: ${plat.archs.join(', ')}.`);
  if (!hasOwn(MODES, req.mode)) blockers.push('Mode must be "check" or "install".');
  const candidates = cat.packages.filter((p) => p.platform === req.platform && p.archs.includes(req.arch));
  const pkg = candidates.find((p) => p.approved && p.version === req.version && p.channel === (req.channel || p.channel)) || null;
  if (!pkg) blockers.push(candidates.length ? (candidates.find((p) => p.version === req.version) ? `Package ${req.version} is not approved: ${candidates.find((p) => p.version === req.version).reason}.` : `No package version ${String(req.version).slice(0, 32)} exists for this platform.`) : 'No approved package exists for this platform and architecture.');
  const profile = pkg ? (pkg.profiles.includes(req.profile || 'default') ? req.profile || 'default' : null) : null;
  if (pkg && !profile) blockers.push(`Profile "${String(req.profile).slice(0, 32)}" is not available for this package (available: ${pkg.profiles.join(', ')}).`);
  if (host) {
    const hb = host.last_heartbeat ? (now - Date.parse(String(host.last_heartbeat).replace(' ', 'T') + 'Z')) / 60000 : null;
    if (hb == null || hb > 1440) warnings.push('This host has not reported in over a day, or never. It may be offline: the command only works when someone can run it on the host.');
    else if (hb > 15) warnings.push(`This host last reported ${Math.round(hb)} minutes ago and may be offline.`);
    if (/python2/.test(String(host.agent_runtime || ''))) warnings.push('The current agent runs on Python 2.7, which is end-of-life. Install Python 3.8+ on the host first.');
    const hp = platformOf(host.os_name); if (hp && plat && hp !== req.platform) blockers.push(`The inventory says this host runs ${host.os_name}, which does not match the selected platform (${plat.title}).`);
    if (host.agent_version && pkg && host.agent_version === pkg.version) warnings.push(`This host already runs version ${pkg.version}.`);
  }
  if (req.mode === 'install' && !host) warnings.push('This is a new host: its operating system could not be detected before you run the command. The preflight on the host checks it and stops if it does not match.');
  return { ok: !blockers.length, blockers, warnings, platform: plat ? { id: req.platform, title: plat.title, service: plat.service } : null, mode: hasOwn(MODES, req.mode) ? { id: req.mode, ...MODES[req.mode] } : null,
    prerequisites: plat ? plat.prerequisites : [], privileges: plat ? plat.privileges : [], installs: req.mode === 'check' ? [] : plat ? plat.installs : [],
    package: pkg ? { version: pkg.version, channel: pkg.channel, file: pkg.file, size: pkg.size, sha256: pkg.sha256, signed: pkg.signed, source_host: new URL(pkg.url).host, profile } : null,
    network: cfg.serverUrl ? [`outbound TLS to ${cfg.serverUrl.replace(/^https?:\/\//, '')}`, ...(pkg ? [`download from ${new URL(pkg.url).host} over HTTPS`] : [])] : [],
    manual_step: 'This console does not install anything on the host. You (or whoever administers the host) must run the command below on it.' };
}

// ---- the commands. Every value is allow-listed first; nothing the browser sent is ever placed in a shell string.
const q = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
const psq = (s) => "'" + String(s).replace(/'/g, "''") + "'";
function commands(cfg, pkg, dep) {
  if (!pkg || !pkg.approved) throw new Error('package is not approved');
  if (!DEP_RX.test(dep.id) || !hasOwn(MODES, dep.mode) || !ID_RX.test(dep.profile) || !VERSION_RX.test(pkg.version) || !SHA_RX.test(pkg.sha256) || !hasOwn(PLATFORMS, pkg.platform)) throw new Error('refusing to build a command from unexpected values');
  const dir = `siem-agent-${pkg.version}`; const ext = PLATFORMS[pkg.platform].archive;
  if (pkg.platform === 'windows') {
    const base = `-Server ${psq(cfg.serverUrl)} -Deployment ${psq(dep.id)} -Profile ${psq(dep.profile)}`;
    const get = `$d = Join-Path $env:TEMP 'siem-agent-deploy'; New-Item -ItemType Directory -Force $d | Out-Null; Invoke-WebRequest -UseBasicParsing ${psq(pkg.url)} -OutFile "$d\\agent.zip"; if ((Get-FileHash "$d\\agent.zip" -Algorithm SHA256).Hash.ToLower() -ne ${psq(pkg.sha256)}) { throw 'package checksum mismatch: not installing' }; Expand-Archive "$d\\agent.zip" $d -Force; `;
    return { shell: 'PowerShell (run as administrator)', run: get + `& "$d\\${dir}\\deploy.ps1" ${base} -Mode ${dep.mode}`, cleanup: get + `& "$d\\${dir}\\deploy.ps1" ${base} -Mode cleanup`, note: 'You will be asked for the deployment token (input is hidden).' };
  }
  const sum = pkg.platform === 'macos' ? 'shasum -a 256 -c -' : 'sha256sum -c -';
  const get = `set -eu; D=$(mktemp -d); cd "$D"; curl --proto '=https' --tlsv1.2 -fsSLo agent.${ext} ${q(pkg.url)}; echo ${q(pkg.sha256 + '  agent.' + ext)} | ${sum}; tar xzf agent.${ext}; cd ${q(dir)}; `;
  if (!PLATFORMS[pkg.platform].archs.includes(dep.arch)) throw new Error('refusing to build a command from unexpected values');
  const base = `--server ${q(cfg.serverUrl)} --deployment ${q(dep.id)} --profile ${q(dep.profile)} --expect-platform ${q(pkg.platform)} --expect-arch ${q(dep.arch)}`;
  return { shell: 'sh (bash or zsh)', run: get + `sudo ./deploy.sh ${base} --mode ${dep.mode}`, cleanup: get + `sudo ./deploy.sh ${base} --mode cleanup`, note: 'You will be asked for the deployment token (input is hidden).' };
}
module.exports = { PLATFORMS, MODES, config, catalog, plan, commands, verifySignature, signedText, urlProblem, platformOf, DEP_RX };
