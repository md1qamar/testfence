export { auditJsTsTestFile, auditPythonTestFile } from './ast-auditor.js';
export { auditCiWorkflowFile, auditComposeFile } from './ci-auditor.js';
export { runDemo } from './demo.js';
export {
  auditWorkspace,
  computeScore,
  diffAuditResults,
  gradeFromScore,
  TOOL_VERSION,
} from './engine.js';
export { auditFixtureOrEnvFile } from './fixture-auditor.js';
export {
  formatAuditHtml,
  formatAuditSarif,
  formatAuditText,
  formatDiffText,
  formatSanitizeText,
  formatTrapText,
} from './report.js';
export { getRule, RULE_CATALOG } from './rules.js';
export {
  generateGuardTemplate,
  sanitizeContent,
  sanitizeWorkspaceFixtures,
} from './sanitizer.js';
export { classifyFile, discoverWorkspaceFiles } from './scanner.js';
export { runEgressTrap } from './trap.js';
export type {
  AuditOptions,
  AuditResult,
  AuditSummary,
  CanaryLeak,
  Category,
  DiffResult,
  FileKind,
  Finding,
  RuleDefinition,
  SanitizeChange,
  SanitizeFileResult,
  SanitizeResult,
  ScannedFile,
  Severity,
  TrapEgressEvent,
  TrapMode,
  TrapOptions,
  TrapResult,
} from './types.js';
export { parseYamlWithLines } from './yaml-parser.js';
