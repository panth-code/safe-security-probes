import { mkdirSync, writeFileSync } from 'node:fs';
import { SafetyGuard } from './core/safety/guard.ts';
import { AuditTrail } from './core/safety/audit.ts';
import { runAllProbes } from './core/bughunt/probes.ts';

const args = process.argv.slice(2);
const target = args[0];
if (!target || !args.includes('--authorised')) {
  console.error('usage: tsx cli.ts <url> --authorised [--jwt <token>]');
  console.error('--authorised confirms you have permission to test this host.');
  process.exit(2);
}
const jwt = args.includes('--jwt') ? args[args.indexOf('--jwt') + 1] : undefined;

const guard = new SafetyGuard({
  // Only the host you name is reachable. Everything else is denied.
  policy: { stagingHosts: [new URL(target).hostname], prodHosts: [], lookOnlyHosts: [], allowProdReadOnlyGet: false },
  audit: new AuditTrail('.audit/audit.ndjson'),
  rateLimitPerMinute: 120, killSwitchAfter5xx: 5, destructiveApproved: false, runId: `run-${Date.now()}`,
});

const { findings, notRun } = await runAllProbes(guard, target, jwt);
const lines = ['# Security probe report', '', `Target: ${target}`, `Date: ${new Date().toISOString().slice(0, 10)}`, '', `## Findings: ${findings.length}`, ''];
for (const f of findings) {
  lines.push(`### ${f.title}`, `${f.verdict} | severity ${f.severity}`, '', f.description, '',
    `- Expected: ${f.expected}`, `- Actual: ${f.actual}`, `- Impact: ${f.userImpact}`, `- Fix: ${f.fixDirection ?? 'n/a'}`, '');
}
if (notRun.length) lines.push('## Not run', '', ...notRun.map((n) => `- ${n.probe}: ${n.reason}`), '');
mkdirSync('output', { recursive: true });
writeFileSync('output/report.md', lines.join('\n'));
console.log(`${findings.length} finding(s), ${notRun.length} probe(s) not run`);
for (const f of findings) console.log(`  [${f.severity}] ${f.title}`);
console.log('wrote output/report.md');
