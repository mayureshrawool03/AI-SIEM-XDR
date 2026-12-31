#!/usr/bin/env node
'use strict';
// Signs one agent package and prints (or merges) its manifest entry (docs/agent-deployment.md). Run on the release host. The Ed25519 PRIVATE key is read from --key at run time
// and is never written anywhere; keep it in your secret manager, not in this repository. The console only holds the PUBLIC key (AGENT_SIGNING_PUBLIC_KEY).
//   node scripts/sign-agent-manifest.cjs --key key.pem --package dist/siem-agent-1.2.0-linux.tar.gz --version 1.2.0 --platform linux --arch x86_64,aarch64 \
//        --url https://pkgs.example.internal/agent/siem-agent-1.2.0-linux.tar.gz [--channel stable] [--profiles default,minimal] [--merge agent-packages.json]
//   node scripts/sign-agent-manifest.cjs --generate-key signing-key.pem      writes a new private key (mode 0600) and prints the public key
const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const { signedText, PLATFORMS } = require('../backend/api/src/agentpkg');
const args = {}; for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
const die = (m) => { console.error('error: ' + m); process.exit(2); };
if (args['generate-key']) {
  if (fs.existsSync(args['generate-key'])) die(args['generate-key'] + ' already exists: refusing to overwrite a key');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(args['generate-key'], privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  console.log(publicKey.export({ type: 'spki', format: 'pem' })); console.error('private key written to ' + args['generate-key'] + ' (mode 0600): store it in your secret manager and keep it off the console server');
  process.exit(0);
}
for (const k of ['key', 'package', 'version', 'platform', 'arch', 'url']) if (!args[k]) die(`--${k} is required`);
if (!PLATFORMS[args.platform]) die('unknown platform');
const buf = fs.readFileSync(args.package); const entry = { version: args.version, channel: args.channel || 'stable', platform: args.platform, arch: args.arch.split(','), file: path.basename(args.package), url: args.url,
  sha256: crypto.createHash('sha256').update(buf).digest('hex'), size: buf.length, profiles: (args.profiles || 'default').split(',') };
if (path.basename(new URL(args.url).pathname) !== entry.file) die('the url must end with the package file name ' + entry.file);
entry.signature = crypto.sign(null, Buffer.from(signedText(entry)), crypto.createPrivateKey(fs.readFileSync(args.key))).toString('base64');
if (args.merge) {
  const m = fs.existsSync(args.merge) ? JSON.parse(fs.readFileSync(args.merge, 'utf8')) : { profiles: {}, packages: [] };
  m.packages = (m.packages || []).filter((p) => !(p.version === entry.version && p.platform === entry.platform)); m.packages.push(entry); fs.writeFileSync(args.merge, JSON.stringify(m, null, 2) + '\n'); console.error('merged into ' + args.merge);
} else console.log(JSON.stringify(entry, null, 2));
