// Generates docs/dashboards.md from backend/api/src/panels.js (single source of truth). Run: node scripts/gen-panel-docs.cjs
const fs = require('fs'); const panels = require('../backend/api/src/panels.js');
const titles = { overview: 'Overview', ueba: 'UEBA', soc: 'SOC Overview', syslogs: 'System Logs', admin: 'Administration', 'threat-intel': 'Threat Intelligence', 'security-events': 'Security Events', fim: 'Integrity Monitoring (FIM)', vulnerabilities: 'Vulnerability Detection', containers: 'Container Security', kubernetes: 'Kubernetes Security', ai: 'AI Analysis', malware: 'Malware Detection' };
let out = '# Dashboards: panel reference\n\n_Generated from `backend/api/src/panels.js` by `scripts/gen-panel-docs.cjs`. The same catalog drives the "i" popover on every panel in the UI._\n\nPermissions: `read` = any signed-in role; `triage`/`allowlist`/`finding_status`/`investigate`/`ai`/`feedback` = analyst and admin; `admin` = admin only. All panels read ClickHouse through the Node API (browsers never reach ClickHouse/Kafka).\n';
for (const d of Object.keys(titles)) {
  out += `\n## ${titles[d]}\n`;
  for (const p of panels.filter((x) => x.dashboard === d)) out += `\n### ${p.title} (\`${p.id}\`)\n- **Metric:** ${p.metric}\n- **Data source:** \`${p.source}\`\n- **Filters:** ${p.filters}\n- **Drill-down:** ${p.drilldown}\n- **Permission:** \`${p.permission}\`\n- **Expected freshness:** ${p.freshness}\n`;
}
fs.writeFileSync(__dirname + '/../docs/dashboards.md', out); console.log('docs/dashboards.md', panels.length, 'panels');
