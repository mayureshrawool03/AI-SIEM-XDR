'use strict';
// What to do about ONE failed configuration check (docs/configuration-assessment.md). Pure.
//  * A playbook belongs to exactly one platform: docker | kubernetes | linux | windows. A finding only ever gets the playbook of its own check on its own platform.
//  * A command is shown only when every name in it is safe to write. A command that CHANGES something is shown only for a server whose operating system was verified by a
//    CURRENT scan that fails the check. Docker and Kubernetes settings are changed where the workload is defined, which the platform does not know, so no change command is built for them.
//  * "general" text is written here. "official" text is only ever a quotation from a retrieved page (retrieve.js).
const SOURCES = require('./sources.json').sources;

const PLATFORM_LABEL = { docker: 'Docker', kubernetes: 'Kubernetes', linux: 'Linux server', windows: 'Windows Server' };
const SAFE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$/;
const safeName = (s) => (SAFE.test(String(s || '')) ? String(s) : '');
const cite = (source, text, step) => ({ source, text, step });

// ------------------------------------------------------------------ Docker: [expected, setting, `docker inspect` format, fix (words), impact, cites]
const DOCKER = {
  'CTR-001': ['The container does not run privileged', 'HostConfig.Privileged', '{{.HostConfig.Privileged}}', 'Remove --privileged (compose: privileged: true) and add only the specific capabilities or devices the workload needs.', 'Software that relied on full device or kernel access stops working until the needed capability or device is granted.',
    [cite('docker_run', '--privileged flag gives all capabilities', 'assess'), cite('docker_cli', 'Enables all Linux kernel capabilities', 'assess')]],
  'CTR-002': ['The Docker socket is not mounted in the container', 'Mounts', '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}', 'Remove the docker.sock mount from the service definition. If API access is truly needed, use a proxy that allows only the required calls.', 'Anything in the container that manages Docker stops working.',
    [cite('docker_security', 'only trusted users should be allowed to control your Docker daemon', 'assess')]],
  'CTR-003': ['The container uses its own process namespace', 'HostConfig.PidMode', '{{.HostConfig.PidMode}}', 'Remove --pid=host (compose: pid: host).', 'Monitoring or debugging tools in the container no longer see host processes.', []],
  'CTR-004': ['The container uses its own network namespace', 'HostConfig.NetworkMode', '{{.HostConfig.NetworkMode}}', 'Remove --network host, attach a bridge or user-defined network and publish only the needed ports.', 'Port numbers and addresses change: clients, firewall rules and health checks may need updating.', []],
  'CTR-005': ['No high-risk capability is added', 'HostConfig.CapAdd', '{{.HostConfig.CapAdd}}', 'Remove the added capabilities, or drop all and add back only the ones shown to be required.', 'Operations that need a removed capability fail with a permission error.',
    [cite('docker_security', 'By default, Docker starts containers with a restricted set of capabilities', 'assess'), cite('docker_run', 'fine grain control over the capabilities using --cap-add and --cap-drop', 'apply')]],
  'CTR-006': ['The container runs as a non-root user', 'Config.User', '{{.Config.User}}', 'Set a non-root USER in the image, or user: / --user where the container is run.', 'File ownership in volumes and the use of ports below 1024 may need changes.', [cite('docker_best', 'If a service can run without privileges, use USER', 'apply')]],
  'CTR-007': ['The root filesystem is read-only', 'HostConfig.ReadonlyRootfs', '{{.HostConfig.ReadonlyRootfs}}', 'Run with --read-only (compose: read_only: true) and give writable paths their own volume or tmpfs.', 'Writes to any other path fail: find the paths the application writes to first.', [cite('docker_cli', "--read-only flag mounts the container's root filesystem as read only", 'apply')]],
  'CTR-008': ['The image is referenced by an immutable tag or a digest', 'Config.Image', '{{.Config.Image}}', 'Reference the image by digest, or by a version tag your registry does not allow to be overwritten.', 'Updates no longer arrive by themselves: plan how the pinned version is moved forward.',
    [cite('docker_best', 'Image tags are mutable', 'assess'), cite('docker_best', 'pin the image version to a specific digest', 'apply')]],
};

// ------------------------------------------------------------------ Kubernetes: [expected, setting, fix, impact, cites]
const K8S = {
  'K8S-001': ['No container is privileged', 'securityContext.privileged', 'Set securityContext.privileged to false (or remove it) in the workload manifest.', 'Software that needs host access stops working until a narrower setting is granted.', [cite('k8s_pss', 'Privileged Pods disable most security mechanisms and must be disallowed', 'assess')]],
  'K8S-002': ['The pod does not use the host network', 'spec.hostNetwork', 'Remove hostNetwork: true and expose the service with a Service or ingress.', 'Addresses, ports and network policy behaviour change.', [cite('k8s_pss', 'Sharing the host namespaces must be disallowed', 'assess')]],
  'K8S-003': ['The pod does not share the host process namespace', 'spec.hostPID', 'Remove hostPID: true.', 'Agents that watch host processes stop seeing them.', [cite('k8s_pss', 'Sharing the host namespaces must be disallowed', 'assess')]],
  'K8S-004': ['No hostPath volume is mounted', 'spec.volumes[].hostPath', 'Replace the hostPath volume with a PersistentVolumeClaim, emptyDir or a projected volume.', 'Data kept on the node is not moved automatically: migrate it first.', [cite('k8s_pss', 'HostPath volumes must be forbidden', 'assess')]],
  'K8S-005': ['Containers are required to run as non-root', 'securityContext.runAsNonRoot', 'Set runAsNonRoot: true and a non-zero runAsUser, using an image that supports it.', 'A container whose image only runs as root will not start.', [cite('k8s_pss', 'Containers must be required to run as non-root users', 'apply')]],
  'K8S-006': ['Every container has resource limits', 'resources.limits', 'Add CPU and memory limits based on measured use.', 'A memory limit that is too low gets the container killed; a low CPU limit slows it.', [cite('k8s_res', 'the kubelet enforces those limits', 'assess')]],
  'K8S-007': ['Images are referenced by an immutable tag or a digest', 'containers[].image', 'Reference images by digest or by an immutable version tag.', 'Updates need a manifest change.', [cite('k8s_img', 'Tags can be moved to point to different images, but digests are fixed', 'assess')]],
  'K8S-RBAC-001': ['cluster-admin is bound only where needed', 'roleRef / subjects', 'Replace the binding with a role that grants only what the subject uses.', 'The subject loses every permission not in the new role: list what it does before changing it.', [cite('k8s_rbac', 'Administrators should not use cluster-admin accounts except where specifically needed', 'apply')]],
  'K8S-RBAC-002': ['Roles list specific verbs and resources', 'rules[]', 'Replace the * entries with the verbs and resources that are used.', 'Callers lose any permission that is not listed.', [cite('k8s_rbac', 'Avoid providing wildcard permissions when possible', 'apply')]],
  'K8S-RBAC-003': ['Cluster-wide read access to Secrets is not granted without need', 'rules[].resources: secrets', 'Move the access to a namespaced Role and name the Secrets where possible.', 'Controllers that read Secrets across namespaces stop working until scoped bindings exist.', [cite('k8s_rbac', 'list and watch access also effectively allow', 'assess')]],
  'K8S-RBAC-004': ['pods/exec and pods/attach are granted only where needed', 'rules[].resources: pods/exec, pods/attach', 'Remove the rule from everyday roles; keep a separate role for emergencies.', 'People or tools that open shells in pods lose that ability.', []],
  'K8S-RBAC-005': ['No role is bound to anonymous or unauthenticated subjects', 'subjects[]', 'Remove the anonymous or unauthenticated subject from the binding. Check whether it is one of the built-in discovery bindings before removing it.', 'Anything that calls the API without credentials is refused.', [cite('k8s_rbac', 'Review bindings for the system:unauthenticated group and remove them where possible', 'apply')]],
};
const K8S_KIND = { Pod: 'pod', Deployment: 'deployment', DaemonSet: 'daemonset', StatefulSet: 'statefulset', Job: 'job', CronJob: 'cronjob', ReplicaSet: 'replicaset', Role: 'role', ClusterRole: 'clusterrole', RoleBinding: 'rolebinding', ClusterRoleBinding: 'clusterrolebinding' };

// ------------------------------------------------------------------ Linux and Windows servers
const sysctl = (key, value, impact, source, anchor) => ({ platform: 'linux', setting: key, impact,
  read: () => `sysctl ${key}`,
  change: () => `printf '%s\\n' '${key} = ${value}' | sudo tee /etc/sysctl.d/99-hardening-${key.replace(/\./g, '-')}.conf && sudo sysctl --system`,
  fix: `Set ${key} = ${value} in a file under /etc/sysctl.d/ and load it. Check for a later file or tool that sets another value.`,
  backup: `Record the current value (the read command above). To roll back, remove the added file and set the recorded value with sudo sysctl -w ${key}=<recorded value>.`,
  cites: [cite(source, anchor, 'assess')] });
const sshReload = (os) => (['ubuntu', 'debian'].includes(os) ? 'ssh' : 'sshd');
const sshd = (key, line, impact, anchor) => ({ platform: 'linux', setting: `sshd ${key}`, impact,
  read: () => `sudo sshd -T | grep -i '^${key.toLowerCase()} '`,
  change: (os) => `sudo sshd -t && sudo systemctl reload ${sshReload(os)}`,
  changeNote: 'Run this only AFTER editing the file: it checks the configuration and reloads the service if the check passes.',
  fix: `In /etc/ssh/sshd_config (or the included file the evidence names) set "${line}". The first value read wins, so edit the earliest occurrence, and review Match blocks. Keep your current session open and test a new sign-in before closing it.`,
  backup: 'Copy every file you edit first (sudo cp -a FILE FILE.bak). To roll back, restore the copy, run sudo sshd -t and reload. Keep console or out-of-band access available.',
  cites: [cite('sshd', anchor, 'assess')] });
const winRead = (path, name) => () => `Get-ItemProperty -Path '${path}' -Name ${name} -ErrorAction SilentlyContinue`;
const LSA = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters';
const RDP = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp';
const UAC = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';
const GPO = 'A Group Policy can set this value and will restore it: if so, change the policy instead.';
const firewall = (profile, key) => ({ platform: 'windows', setting: `Windows Firewall ${profile} profile`, impact: 'Turning the firewall on can block traffic that has no allow rule, including your own remote session. Review inbound rules first and keep console access.',
  read: () => `Get-NetFirewallProfile -Profile ${profile} | Select-Object Name, Enabled`, change: () => `Set-NetFirewallProfile -Profile ${profile} -Enabled True`,
  fix: `Turn the ${profile} profile on, after confirming allow rules exist for the services this server provides. ${GPO}`, backup: `Export the rules first (netsh advfirewall export C:\\Temp\\firewall.wfw). To roll back: Set-NetFirewallProfile -Profile ${profile} -Enabled False.`,
  cites: [cite('ms_fw', 'Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True', 'apply')], key });
const SERVER = {
  'LNX-SYS-001': sysctl('kernel.randomize_va_space', 2, 'Takes effect for newly started programs. Rare old software that needs fixed addresses may fail.', 'kern_kernel', 'select the type of process address space randomization'),
  'LNX-SYS-002': sysctl('fs.protected_symlinks', 1, 'Programs that follow links created by other users in sticky world-writable folders are refused.', 'kern_fs', 'symlink-based time-of-check-time-of-use race'),
  'LNX-SYS-003': sysctl('fs.protected_hardlinks', 1, 'Creating hard links to files the user does not own is refused.', 'kern_fs', 'hardlink-based time-of-check-time-of-use race'),
  'LNX-SYS-004': sysctl('net.ipv4.tcp_syncookies', 1, 'Used only when the SYN queue overflows; no restart is needed.', 'kern_ip', 'Send out syncookies when the syn backlog queue of a socket overflows'),
  'LNX-SYS-005': sysctl('net.ipv4.conf.all.accept_redirects', 0, 'A host that relies on ICMP redirects for routing can lose paths. Confirm the routing design first, especially on a router.', 'kern_ip', 'Accept ICMP redirect messages'),
  'LNX-SSH-001': sshd('PermitEmptyPasswords', 'PermitEmptyPasswords no', 'Accounts without a password can no longer sign in over SSH.', 'PermitEmptyPasswords'),
  'LNX-SSH-002': sshd('PermitRootLogin', 'PermitRootLogin prohibit-password', 'Root can no longer sign in with a password: confirm another administrator path (a key or a sudo account) works first.', 'Specifies whether root can log in using ssh(1)'),
  'LNX-PERM-001': { platform: 'linux', setting: '/etc/shadow permissions', impact: 'Software that wrongly relied on reading the file stops working.', read: () => "stat -c '%a %U %G %n' /etc/shadow", change: () => 'sudo chmod o-rwx /etc/shadow',
    fix: 'Remove all permissions for "other" on /etc/shadow, and find what changed them.', backup: 'Record the current mode with the read command. Do not restore access for other users unless the vendor of the software that needs it says so.', cites: [cite('shadow', 'This file must not be readable by regular users', 'assess')] },
  'WIN-CFG-001': { platform: 'windows', setting: 'SMB1 (LanmanServer)', impact: 'Clients and devices that only speak SMBv1 can no longer reach shares on this server.', read: () => 'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol', change: () => 'Set-SmbServerConfiguration -EnableSMB1Protocol $false',
    fix: 'Find any SMBv1 client first, then disable SMBv1 on the server.', backup: `Record the current setting. To roll back: Set-SmbServerConfiguration -EnableSMB1Protocol $true (this restores the old protocol and its risk).`,
    cites: [cite('ms_smb1', "Windows doesn't install SMBv1", 'assess'), cite('ms_smb1', 'Set-SmbServerConfiguration -EnableSMB1Protocol $false', 'apply')] },
  'WIN-CFG-002': { platform: 'windows', setting: 'Remote Desktop UserAuthentication', impact: 'Remote Desktop clients that do not support Network Level Authentication can no longer connect.', read: winRead(RDP, 'UserAuthentication'), change: () => `Set-ItemProperty -Path '${RDP}' -Name UserAuthentication -Value 1`,
    fix: `Require Network Level Authentication for Remote Desktop. ${GPO}`, backup: 'Export the key first (reg export "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" C:\\Temp\\rdp.reg). Keep console access: to roll back, set the value to its recorded setting.', cites: [cite('ms_nla', 'users must authenticate themselves before a remote session is established', 'assess')] },
  'WIN-CFG-003': { platform: 'windows', setting: 'EnableLUA', impact: 'A restart is needed. Scripts or old applications that assume full elevation may prompt or fail.', read: winRead(UAC, 'EnableLUA'), change: () => `Set-ItemProperty -Path '${UAC}' -Name EnableLUA -Value 1`,
    fix: `Enable "Run all administrators in Admin Approval Mode" and plan a restart. ${GPO}`, backup: 'Record the current value; to roll back set it again and restart.', cites: [cite('ms_uac', 'Run all administrators in Admin Approval Mode', 'apply')] },
  'WIN-CFG-004': firewall('Domain'), 'WIN-CFG-005': firewall('Private'), 'WIN-CFG-006': firewall('Public'),
};

// Extra passages that state what the recommended ACTION is (step 'apply'). Only wording that was read verbatim on the live page when it was added (2026-11-30); the retrieval step still checks each one
// against the current page, so a page that changes makes it "wording not found", never a silent pass. Linux checks that have no entry here (sshd, kernel.randomize_va_space, accept_redirects) have no registered
// passage that states the recommended value, so a suggestion to change them can be shown but never as documentation-supported.
const APPLY = {
  'LNX-SYS-002': [cite('kern_fs', 'symlinks are permitted to be followed only when outside a sticky world-writable directory', 'apply')],
  'LNX-SYS-003': [cite('kern_fs', 'hardlinks cannot be created by users if they do not already own the source file', 'apply')],
  'LNX-SYS-004': [cite('kern_ip', 'Send out syncookies when the syn backlog queue of a socket overflows', 'apply')],
  'LNX-PERM-001': [cite('shadow', 'This file must not be readable by regular users', 'apply')],
  'WIN-CFG-002': [cite('ms_nla', 'Enabling NLA is recommended for most environments', 'apply')],
};
for (const [id, cites] of Object.entries(APPLY)) SERVER[id].cites.push(...cites);
// What a suggested step must say to count as "the same action as the documentation passage": words for the setting (terms), the target (expect / numeric), and what would contradict it (forbid).
// A step that does not match is never verified, whatever it cites. `needs` is an extra word every matching step must contain (the firewall profile).
const VERIFY = {
  'LNX-SYS-001': { terms: ['randomize_va_space'], numeric: ['2'] },
  'LNX-SYS-002': { terms: ['protected_symlinks'], numeric: ['1'] },
  'LNX-SYS-003': { terms: ['protected_hardlinks'], numeric: ['1'] },
  'LNX-SYS-004': { terms: ['tcp_syncookies'], numeric: ['1', '2'] },
  'LNX-SYS-005': { terms: ['accept_redirects'], numeric: ['0'] },
  'LNX-SSH-001': { terms: ['permitemptypasswords'], expect: '\\bno\\b', forbid: '\\byes\\b' },
  'LNX-SSH-002': { terms: ['permitrootlogin'], expect: '\\b(no|prohibit-password|without-password|forced-commands-only)\\b', forbid: '\\byes\\b' },
  'LNX-PERM-001': { terms: ['/etc/shadow', 'shadow'], expect: '(chmod|o-rwx|permissions? (for|of) (others|other users)|not (be )?readable|unreadable|no permission)', forbid: '(world[- ]readable|chmod\\s+(\\+r|o\\+r|a\\+r|[0-7]{2}[4-7]))' },
  'WIN-CFG-001': { terms: ['smbv?1'], expect: '\\b(disable|disabled|turn(ing)? off|\\$false|remove)\\b', forbid: '\\b(enable|enabled)\\s+smb' },
  'WIN-CFG-002': { terms: ['network level authentication', '\\bnla\\b', 'userauthentication'], expect: '\\b(require|required|enable|enabled)\\b|\\bturn(ing)?\\b[^.]{0,60}\\bon\\b', forbid: '\\b(disable|disabled)\\b|\\bturn(ing)?\\b[^.]{0,60}\\boff\\b' },
  'WIN-CFG-003': { terms: ['uac', 'user account control', 'admin approval', 'enablelua'], expect: '\\b(enable|enabled|turn on|run all administrators)\\b', forbid: '\\b(disable|disabled|turn off)\\b' },
  'WIN-CFG-004': { terms: ['firewall'], needs: 'domain', expect: '\\b(enable|enabled|true)\\b|\\b(turn(ing)?|switch(ing)?)\\b[^.]{0,60}\\bon\\b', forbid: '\\b(disable|disabled|false)\\b|\\b(turn(ing)?|switch(ing)?)\\b[^.]{0,60}\\boff\\b' },
  'WIN-CFG-005': { terms: ['firewall'], needs: 'private', expect: '\\b(enable|enabled|true)\\b|\\b(turn(ing)?|switch(ing)?)\\b[^.]{0,60}\\bon\\b', forbid: '\\b(disable|disabled|false)\\b|\\b(turn(ing)?|switch(ing)?)\\b[^.]{0,60}\\boff\\b' },
  'WIN-CFG-006': { terms: ['firewall'], needs: 'public', expect: '\\b(enable|enabled|true)\\b|\\b(turn(ing)?|switch(ing)?)\\b[^.]{0,60}\\bon\\b', forbid: '\\b(disable|disabled|false)\\b|\\b(turn(ing)?|switch(ing)?)\\b[^.]{0,60}\\boff\\b' },
};
for (const [id, v] of Object.entries(VERIFY)) SERVER[id].verify = v;

const platformOf = (scope, osPlatform) => (scope === 'container' ? 'docker' : scope === 'k8s' ? 'kubernetes' : scope === 'server' && ['linux', 'windows'].includes(osPlatform) ? osPlatform : '');
/** -> the playbook of this check ON THIS PLATFORM, or null. A check id can never pick up another platform's advice */
function playbook(platform, checkId) {
  if (platform === 'docker' && DOCKER[checkId]) { const [expected, setting, format, fix, impact, cites] = DOCKER[checkId]; return { platform, expected, setting, format, fix, impact, cites }; }
  if (platform === 'kubernetes' && K8S[checkId]) { const [expected, setting, fix, impact, cites] = K8S[checkId]; return { platform, expected, setting, fix, impact, cites }; }
  const s = SERVER[checkId];
  return s && s.platform === platform ? { ...s } : null;
}

/** f: the finding (findings.js). sources: described sources (retrieve.describe). -> ordered steps */
function plan(f, pb, described) {
  const item = (basis, text, extra = {}) => ({ basis, text, refs: [], ...extra });
  const cmd = (command, note) => (command ? { command, command_note: `${note} Review it and run it yourself: KAVACH runs nothing.` } : {});
  const current = f.state === 'failing';
  const where = f.resource.kind === 'Host' ? `host ${f.resource.name}` : `${f.resource.kind} ${f.resource.namespace ? f.resource.namespace + '/' : ''}${f.resource.name}${f.resource.cluster ? ` in cluster ${f.resource.cluster}` : ''}`;
  const official = (step) => (described.sources || []).flatMap((s) => s.supports.filter((x) => x.step === step).map((x) => item('official', `${s.publisher}, "${s.title}": “${x.excerpt}”`, { refs: [s.ref], source_ref: s.ref })));
  const evidence = item('verified', `The scan of ${f.last_failed_text} reported: ${f.evidence}`, { refs: ['E1'] });
  const notCurrent = current ? [] : [item('verified', f.state_text, { refs: ['E2'] })];
  if (!pb) {
    return [{ id: 'confirm', title: 'Confirm the finding', items: [evidence, ...notCurrent] }, { id: 'assess', title: 'Assess exposure and operational impact', items: [item('general', 'No platform-specific guidance is written for this check. Confirm the platform and the setting before deciding on any change.')] },
      { id: 'verify', title: 'Verify with new evidence', items: [item('verified', 'Only a later scan that no longer reports this check shows that it is fixed.')] }];
  }
  let readCmd = {}; let changeCmd = {};
  const name = safeName(f.resource.name); const ns = f.resource.namespace ? safeName(f.resource.namespace) : '';
  if (pb.platform === 'docker' && name) readCmd = cmd(`docker inspect --format '${pb.format}' ${name}`, 'Read-only. Run it on the Docker host that reported this container.');
  if (pb.platform === 'kubernetes' && name && K8S_KIND[f.resource.kind] && (!f.resource.namespace || ns)) readCmd = cmd(`kubectl get ${K8S_KIND[f.resource.kind]} ${name}${ns ? ' -n ' + ns : ''} -o yaml`, `Read-only. First confirm that your kubectl context is the cluster "${String(f.resource.cluster || 'unknown').slice(0, 60)}": the platform cannot check that.`);
  if (pb.platform === 'linux' || pb.platform === 'windows') {
    readCmd = cmd(pb.read(f.os.id), `Read-only. ${pb.platform === 'windows' ? 'PowerShell.' : 'Shell.'}`);
    if (current && f.os.verified) changeCmd = cmd(pb.change(f.os.id), `Changes this server (${f.os.name}). ${pb.changeNote || ''} Standard syntax for this operating system; not taken from a vendor advisory.`);
  }
  const apply = [...official('apply'), item('general', pb.fix, changeCmd)];
  if (pb.platform === 'docker') apply.push(item('general', 'A running container cannot be changed in place for this: change its compose file, run command or image, then recreate it. The platform does not know where it is defined.'));
  if (pb.platform === 'kubernetes') apply.push(item('general', 'Change the source of the object (manifest, Helm chart or GitOps repository) and deploy it. A direct edit can be overwritten by the next deployment, and many Pod fields cannot be edited.'));
  if (!current) apply.push(item('general', 'No change command is shown because the latest evidence does not show this check failing now. Confirm the current state first.'));
  else if ((pb.platform === 'linux' || pb.platform === 'windows') && !f.os.verified) apply.push(item('general', 'No change command is shown because the operating system and version are not verified.'));
  const backup = pb.platform === 'docker' ? 'Keep the current compose file or run command and the image digest. Back up volumes the workload writes to. To roll back, recreate the container from the saved definition.'
    : pb.platform === 'kubernetes' ? 'Save the current manifest (the read command above). To roll back, apply the saved version or use your deployment tool\'s rollback; kubectl rollout undo applies only to Deployments, DaemonSets and StatefulSets.' : pb.backup;
  return [
    { id: 'confirm', title: 'Confirm the affected resource, setting and evidence', items: [evidence, ...notCurrent, item('verified', `Resource: ${where}. Setting: ${pb.setting}. Expected: ${f.expected}.`, { refs: ['E1', 'E3'] }), item('general', 'Confirm the current value yourself before planning a change.', readCmd)] },
    { id: 'assess', title: 'Assess exposure, dependencies, impact and maintenance', items: [...official('assess'), item('general', `Likely impact: ${pb.impact}`), item('general', 'Ask the owner what depends on this resource and when it can be restarted or briefly unavailable. The platform does not collect this.')] },
    { id: 'apply', title: pb.platform === 'docker' || pb.platform === 'kubernetes' ? 'Change the setting where the workload is defined' : 'Apply the configuration change', items: apply },
    { id: 'prepare', title: 'Prerequisites, backup, validation and rollback', items: [item('general', 'Before changing: test on a similar non-production system, agree a maintenance window, and make sure you can still get in if it goes wrong.'), item('general', backup), ...official('prepare')] },
    { id: 'verify', title: 'Verify with new evidence', items: [item('general', 'Check that the service or workload works, then read the setting again.', readCmd),
      item('verified', f.resource.kind === 'Host' ? 'It counts as fixed only when a later configuration scan of this host records a pass for this check. Marking a step complete verifies nothing.' : 'It counts as fixed only when the collector observes this resource again, later, without this failure. Marking a step complete verifies nothing.', { refs: ['E2'] })] },
  ];
}
/** the source entries a playbook cites, grouped per page, ready for retrieve.describe */
function wantedSources(pb) {
  const by = new Map();
  for (const c of (pb ? pb.cites : [])) { const meta = SOURCES[c.source]; const w = by.get(c.source) || by.set(c.source, { source: c.source, ...meta, anchors: [] }).get(c.source); w.anchors.push({ text: c.text, step: c.step }); }
  return [...by.values()];
}

module.exports = { PLATFORM_LABEL, DOCKER, K8S, SERVER, SOURCES, playbook, platformOf, plan, wantedSources, safeName };
