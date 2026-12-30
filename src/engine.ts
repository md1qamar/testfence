import fs from 'node:fs';
import path from 'node:path';
import { auditJsTsTestFile, auditPythonTestFile } from './ast-auditor.js';
import { auditCiWorkflowFile, auditComposeFile } from './ci-auditor.js';
import { auditFixtureOrEnvFile } from './fixture-auditor.js';
import { SEVERITY_ORDER, SEVERITY_WEIGHT } from './rules.js';
import { discoverWorkspaceFiles } from './scanner.js';
import type {
  AuditOptions,
  AuditResult,
  Category,
  DiffResult,
  FileKind,
  Finding,
  Severity,
  SeverityCounts,
} from './types.js';

export const TOOL_VERSION = '0.1.0';

export function gradeFromScore(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

export function computeScore(findings: Finding[]): number {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHT[f.severity];
  }
  return Math.max(0, 100 - penalty);
}

export function countBySeverity(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return counts;
}

export function countByCategory(findings: Finding[]): Record<Category, number> {
  const counts: Record<Category, number> = {
    egress: 0,
    credential: 0,
    pii: 0,
    endpoint: 0,
    'ci-exfil': 0,
    infra: 0,
    telemetry: 0,
  };
  for (const f of findings) {
    counts[f.category]++;
  }
  return counts;
}

export function exceedsFailThreshold(
  findings: Finding[],
  failOn: Severity | 'none',
  score: number,
  minScore: number
): boolean {
  if (score < minScore) return true;
  if (failOn === 'none') return false;
  const threshold = SEVERITY_ORDER[failOn];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
}

export function auditWorkspace(options: AuditOptions): AuditResult {
  const startedAt = Date.now();
  const rootDir = path.resolve(options.rootDir);
  const failOn = options.failOn ?? 'high';
  const minScore = options.minScore ?? 70;
  const allowHosts = options.allowHosts ?? [];
  const ignorePaths = options.ignorePaths ?? [];
  const onlyRules = options.onlyRules && options.onlyRules.length > 0 ? new Set(options.onlyRules) : null;
  const skipRules = options.skipRules && options.skipRules.length > 0 ? new Set(options.skipRules) : null;

  const discovered = discoverWorkspaceFiles(rootDir, ignorePaths);
  const filesByKind: Record<FileKind, number> = {
    'test-js': 0,
    'test-py': 0,
    fixture: 0,
    'env-test': 0,
    'ci-workflow': 0,
    compose: 0,
    'test-config': 0,
  };

  let allFindings: Finding[] = [];

  for (const file of discovered) {
    filesByKind[file.kind]++;
    const content = fs.readFileSync(file.absPath, 'utf8');

    let fileFindings: Finding[] = [];
    if (file.kind === 'test-js') {
      fileFindings = auditJsTsTestFile(file.relPath, content, allowHosts);
    } else if (file.kind === 'test-py') {
      fileFindings = auditPythonTestFile(file.relPath, content, allowHosts);
    } else if (file.kind === 'fixture' || file.kind === 'env-test' || file.kind === 'test-config') {
      fileFindings = auditFixtureOrEnvFile(file.relPath, file.kind, content, allowHosts);
    } else if (file.kind === 'ci-workflow') {
      fileFindings = auditCiWorkflowFile(file.relPath, content);
    } else if (file.kind === 'compose') {
      fileFindings = auditComposeFile(file.relPath, content);
    }

    if (onlyRules) {
      fileFindings = fileFindings.filter((f) => onlyRules.has(f.ruleId));
    }
    if (skipRules) {
      fileFindings = fileFindings.filter((f) => !skipRules.has(f.ruleId));
    }
    allFindings.push(...fileFindings);
  }

  // Deterministic sort: severity desc, file asc, line asc, column asc
  allFindings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.column - b.column;
  });

  const score = computeScore(allFindings);
  const grade = gradeFromScore(score);
  const failed = exceedsFailThreshold(allFindings, failOn, score, minScore);

  return {
    tool: 'testfence',
    version: TOOL_VERSION,
    rootDir,
    generatedAt: new Date().toISOString(),
    summary: {
      score,
      grade,
      passed: !failed,
      fileCount: discovered.length,
      filesByKind,
      counts: countBySeverity(allFindings),
      categoryCounts: countByCategory(allFindings),
      failOn,
      minScore,
      durationMs: Math.max(1, Date.now() - startedAt),
    },
    findings: allFindings,
    scannedFiles: discovered.map((d) => ({
      path: d.relPath,
      kind: d.kind,
      sizeBytes: d.sizeBytes,
    })),
  };
}

export function diffAuditResults(
  baseline: AuditResult,
  current: AuditResult,
  baselinePath: string,
  failOn: Severity | 'none' = 'high'
): DiffResult {
  const baseKeys = new Set(baseline.findings.map((f) => f.fingerprint));
  const curKeys = new Set(current.findings.map((f) => f.fingerprint));

  const added = current.findings.filter((f) => !baseKeys.has(f.fingerprint));
  const resolved = baseline.findings.filter((f) => !curKeys.has(f.fingerprint));
  const unchangedCount = current.findings.length - added.length;

  const failed =
    failOn !== 'none' &&
    added.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]);

  return {
    tool: 'testfence',
    baselinePath,
    currentRoot: current.rootDir,
    added,
    resolved,
    unchangedCount,
    passed: !failed,
  };
}
