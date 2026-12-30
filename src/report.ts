import { RULE_CATALOG } from './rules.js';
import type { AuditResult, DiffResult, SanitizeResult, Severity, TrapResult } from './types.js';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  magenta: '\x1b[35m',
};

function paint(text: string, code: string, color: boolean): string {
  return color ? `${code}${text}${ANSI.reset}` : text;
}

function severityColor(sev: Severity): string {
  if (sev === 'critical') return ANSI.red;
  if (sev === 'high') return ANSI.magenta;
  if (sev === 'medium') return ANSI.yellow;
  return ANSI.cyan;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatAuditText(result: AuditResult, color = false): string {
  const { summary, findings } = result;
  const statusTag = summary.passed
    ? paint('PASS', ANSI.green + ANSI.bold, color)
    : paint('FAIL', ANSI.red + ANSI.bold, color);

  const lines: string[] = [];
  lines.push(
    `${paint(`testfence v${result.version}`, ANSI.bold, color)} :: ${statusTag} (Containment ${summary.score}/100, Grade ${summary.grade})`
  );
  lines.push(
    `Scope: ${summary.fileCount} file(s) [js=${summary.filesByKind['test-js']}, py=${summary.filesByKind['test-py']}, fixture=${summary.filesByKind.fixture}, env=${summary.filesByKind['env-test']}, ci=${summary.filesByKind['ci-workflow']}, compose=${summary.filesByKind.compose}, cfg=${summary.filesByKind['test-config']}] | Time: ${summary.durationMs}ms`
  );
  lines.push(
    `Counts: critical=${summary.counts.critical}, high=${summary.counts.high}, medium=${summary.counts.medium}, low=${summary.counts.low} | failOn=${summary.failOn}, minScore=${summary.minScore}`
  );

  if (findings.length === 0) {
    lines.push(paint('No test-environment exfiltration vectors detected.', ANSI.green, color));
    return lines.join('\n');
  }

  lines.push('');
  for (const f of findings) {
    const tag = paint(`[${f.severity.toUpperCase()}]`, severityColor(f.severity), color);
    lines.push(`${tag} ${f.ruleId} ${f.file}:${f.line}:${f.column}`);
    lines.push(`  ${f.message}`);
    if (f.snippet) {
      lines.push(`  > ${f.snippet}`);
    }
    lines.push(`  fix: ${f.remediation}`);
  }

  return lines.join('\n');
}

export function formatAuditSarif(result: AuditResult): string {
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'testfence',
            version: result.version,
            informationUri: 'https://github.com/md1qamar/testfence',
            rules: RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: {
                category: r.category,
                cwe: r.cwe,
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: Math.max(1, f.line),
                  startColumn: Math.max(1, f.column),
                },
              },
            },
          ],
          partialFingerprints: {
            primaryLocationLineHash: f.fingerprint,
          },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function formatAuditHtml(result: AuditResult): string {
  const { summary, findings } = result;
  const rows = findings
    .map(
      (f) => `<tr>
  <td><span class="badge ${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
  <td><code>${escapeHtml(f.ruleId)}</code></td>
  <td><code>${escapeHtml(f.file)}:${f.line}:${f.column}</code></td>
  <td>${escapeHtml(f.message)}<div class="snippet"><code>${escapeHtml(f.snippet)}</code></div><div class="fix">Fix: ${escapeHtml(f.remediation)}</div></td>
</tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>testfence Report — ${escapeHtml(result.rootDir)}</title>
  <style>
    :root { color-scheme: dark; --bg: #0b1020; --card: #121a30; --text: #e2e8f0; --muted: #94a3b8; --border: #23304f; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
    .wrap { max-width: 1120px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: center; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 18px; }
    .score { font-size: 2rem; font-weight: 700; }
    .pass { color: #34d399; } .fail { color: #f87171; }
    .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
    .stat { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .stat .label { color: var(--muted); font-size: 12px; text-transform: uppercase; }
    .stat .val { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
    th, td { text-align: left; padding: 12px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 13px; }
    th { background: #16203a; color: var(--muted); font-weight: 600; }
    .badge { padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .critical { background: #7f1d1d; color: #fecaca; }
    .high { background: #701a75; color: #f5d0fe; }
    .medium { background: #78350f; color: #fde68a; }
    .low { background: #164e63; color: #a5f3fc; }
    .snippet { margin-top: 6px; padding: 6px 8px; background: #090d19; border-radius: 6px; color: #cbd5e1; overflow-x: auto; }
    .fix { margin-top: 6px; color: #93c5fd; font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1 style="margin:0 0 6px 0;font-size:1.3rem;">testfence Containment Report</h1>
        <div style="color:var(--muted);font-size:13px;">Workspace: <code>${escapeHtml(result.rootDir)}</code> · Generated: ${escapeHtml(result.generatedAt)}</div>
      </div>
      <div class="score ${summary.passed ? 'pass' : 'fail'}">${summary.score}/100 (${summary.grade})</div>
    </div>
    <div class="grid">
      <div class="stat"><div class="label">Critical</div><div class="val">${summary.counts.critical}</div></div>
      <div class="stat"><div class="label">High</div><div class="val">${summary.counts.high}</div></div>
      <div class="stat"><div class="label">Medium</div><div class="val">${summary.counts.medium}</div></div>
      <div class="stat"><div class="label">Files Scanned</div><div class="val">${summary.fileCount}</div></div>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details &amp; Remediation</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No findings detected.</td></tr>'}</tbody>
    </table>
  </div>
</body>
</html>`;
}

export function formatTrapText(result: TrapResult, color = false): string {
  const status = result.containmentPassed
    ? paint('CONTAINED', ANSI.green + ANSI.bold, color)
    : paint('EXFIL_ATTEMPT', ANSI.red + ANSI.bold, color);

  const lines: string[] = [];
  lines.push(
    `${paint('testfence trap', ANSI.bold, color)} :: ${status} (mode=${result.mode}, exit=${result.exitCode ?? 'null'}, time=${result.durationMs}ms)`
  );
  lines.push(`Command: ${result.command.join(' ')}`);
  lines.push(
    `Egress: total=${result.egressEvents.length}, blocked=${result.blockedCount}, loopback=${result.allowedLoopbackCount}, canaryLeaks=${result.canaryLeaks.length}`
  );
  if (result.scrubbedEnvKeys.length > 0) {
    lines.push(`Scrubbed Host Env Keys (${result.scrubbedEnvKeys.length}): ${result.scrubbedEnvKeys.join(', ')}`);
  }
  lines.push(`Injected Canaries (${result.injectedCanaries.length}): ${result.injectedCanaries.join(', ')}`);

  if (result.egressEvents.length > 0) {
    lines.push('');
    lines.push('Outbound Egress Attempts:');
    for (const ev of result.egressEvents) {
      const tag = ev.blocked ? paint('[BLOCKED]', ANSI.red, color) : paint('[AUDITED]', ANSI.yellow, color);
      const canaryNote =
        ev.canaryInPayload && ev.canaryInPayload.length > 0
          ? ` | CANARY=${ev.canaryInPayload.join(',')}`
          : '';
      lines.push(
        `  ${tag} ${ev.layer.toUpperCase()} -> ${ev.destination}${ev.port ? `:${ev.port}` : ''} (${ev.reason})${canaryNote}`
      );
      if (ev.stackFrame) {
        lines.push(`    at ${ev.stackFrame}`);
      }
    }
  }

  if (result.canaryLeaks.length > 0) {
    lines.push('');
    lines.push('Canary Secret Leaks Detected:');
    for (const leak of result.canaryLeaks) {
      lines.push(`  [LEAK] ${leak.canaryName} via ${leak.channel} (${leak.location}): ${leak.preview}`);
    }
  }

  return lines.join('\n');
}

export function formatSanitizeText(result: SanitizeResult, color = false): string {
  const modeLabel = result.written ? 'WRITTEN' : 'DRY-RUN';
  const lines: string[] = [];
  lines.push(
    `${paint(`testfence sanitize (${modeLabel})`, ANSI.bold, color)} :: scanned=${result.filesScanned}, changed=${result.filesChanged}, replacements=${result.totalReplacements}`
  );
  for (const f of result.files) {
    if (!f.changed) continue;
    lines.push(`  ${f.file} (${f.changeCount} replacement(s))`);
    for (const c of f.changes) {
      lines.push(`    L${c.line} [${c.kind}] ${c.beforePreview} -> ${c.replacement}`);
    }
  }
  return lines.join('\n');
}

export function formatDiffText(result: DiffResult, color = false): string {
  const status = result.passed
    ? paint('PASS', ANSI.green + ANSI.bold, color)
    : paint('FAIL', ANSI.red + ANSI.bold, color);
  const lines: string[] = [];
  lines.push(
    `${paint('testfence diff', ANSI.bold, color)} :: ${status} (added=${result.added.length}, resolved=${result.resolved.length}, unchanged=${result.unchangedCount})`
  );
  for (const f of result.added) {
    lines.push(`  + [${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
  }
  for (const f of result.resolved) {
    lines.push(`  - [RESOLVED] ${f.ruleId} ${f.file}:${f.line}`);
  }
  return lines.join('\n');
}
