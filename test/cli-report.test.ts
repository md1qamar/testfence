import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runCli } from '../src/cli.js';
import { auditWorkspace, diffAuditResults } from '../src/engine.js';
import { formatAuditHtml, formatAuditSarif } from '../src/report.js';

test('CLI audit, SARIF 2.1.0, HTML report, and baseline diff end-to-end', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'testfence-cli-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'tests', 'fixtures'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'tests', 'fixtures', 'seed.json'),
      JSON.stringify({ email: 'ops@realcompany.com' }),
      'utf8'
    );

    const baselineAudit = auditWorkspace({ rootDir: tmpDir });
    assert.equal(baselineAudit.summary.passed, false);
    assert.equal(baselineAudit.findings.length, 1);

    const sarif = JSON.parse(formatAuditSarif(baselineAudit)) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string }> }>;
    };
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]?.results[0]?.ruleId, 'TF-PII-001');

    const html = formatAuditHtml(baselineAudit);
    assert.match(html, /testfence Containment Report/);
    assert.match(html, /TF-PII-001/);

    const baselineFile = path.join(tmpDir, 'baseline.json');
    fs.writeFileSync(baselineFile, JSON.stringify(baselineAudit), 'utf8');

    // Unchanged workspace passes diff against baseline
    const sameDiff = diffAuditResults(baselineAudit, baselineAudit, baselineFile);
    assert.equal(sameDiff.passed, true);
    assert.equal(sameDiff.added.length, 0);

    // Adding a new leak fails diff
    fs.writeFileSync(
      path.join(tmpDir, '.env.test'),
      `GITHUB_TOKEN=${'ghp_' + 'NewToken9876543210abcdefgh'}\n`,
      'utf8'
    );
    const updatedAudit = auditWorkspace({ rootDir: tmpDir });
    const regressedDiff = diffAuditResults(baselineAudit, updatedAudit, baselineFile);
    assert.equal(regressedDiff.passed, false);
    assert.equal(regressedDiff.added.length, 1);
    assert.equal(regressedDiff.added[0]?.ruleId, 'TF-CRED-001');

    // CLI audit exits 1 when failing threshold and writes JSON file
    const outJson = path.join(tmpDir, 'out', 'audit.json');
    const code = await runCli(['audit', tmpDir, '--format', 'json', '--out', outJson]);
    assert.equal(code, 1);
    const writtenJson = JSON.parse(fs.readFileSync(outJson, 'utf8')) as { summary: { passed: boolean } };
    assert.equal(writtenJson.summary.passed, false);

    // CLI init-guard generates file
    const guardOut = path.join(tmpDir, 'tests', 'test-egress-guard.mjs');
    const guardCode = await runCli(['init-guard', '--target', 'node', '--out', guardOut]);
    assert.equal(guardCode, 0);
    assert.equal(fs.existsSync(guardOut), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI demo executes offline and succeeds', async () => {
  const tmpOut = path.join(os.tmpdir(), `testfence-demo-out-${Date.now()}.txt`);
  try {
    const code = await runCli(['demo', '--no-color', '--out', tmpOut]);
    assert.equal(code, 0);
    const text = fs.readFileSync(tmpOut, 'utf8');
    assert.match(text, /Baseline Static Audit/);
    assert.match(text, /Live Egress & Canary-Exfiltration Trap/);
    assert.match(text, /Deterministic Fixture & \.env\.test Scrubber/);
    assert.match(text, /Post-Hardening Re-Audit/);
    assert.match(text, /Containment 100\/100, Grade A/);
  } finally {
    if (fs.existsSync(tmpOut)) fs.rmSync(tmpOut);
  }
});
