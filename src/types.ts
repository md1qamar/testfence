export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type Category =
  | 'egress'
  | 'credential'
  | 'pii'
  | 'endpoint'
  | 'ci-exfil'
  | 'infra'
  | 'telemetry';

export type FileKind =
  | 'test-js'
  | 'test-py'
  | 'fixture'
  | 'env-test'
  | 'ci-workflow'
  | 'compose'
  | 'test-config';

export interface RuleDefinition {
  id: string;
  title: string;
  category: Category;
  severity: Severity;
  description: string;
  remediation: string;
  cwe: string;
}

export interface ScannedFile {
  absPath: string;
  relPath: string;
  kind: FileKind;
  sizeBytes: number;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  category: Category;
  file: string;
  line: number;
  column: number;
  message: string;
  snippet: string;
  remediation: string;
  fingerprint: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface AuditOptions {
  rootDir: string;
  failOn?: Severity | 'none';
  minScore?: number;
  allowHosts?: string[];
  ignorePaths?: string[];
  onlyRules?: string[];
  skipRules?: string[];
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface AuditSummary {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  passed: boolean;
  fileCount: number;
  filesByKind: Record<FileKind, number>;
  counts: SeverityCounts;
  categoryCounts: Record<Category, number>;
  failOn: Severity | 'none';
  minScore: number;
  durationMs: number;
}

export interface AuditResult {
  tool: 'testfence';
  version: string;
  rootDir: string;
  generatedAt: string;
  summary: AuditSummary;
  findings: Finding[];
  scannedFiles: Array<{ path: string; kind: FileKind; sizeBytes: number }>;
}

export type TrapMode = 'block' | 'audit';

export interface TrapOptions {
  command: string[];
  cwd?: string;
  mode?: TrapMode;
  allowHosts?: string[];
  scrubHostEnv?: boolean;
  injectCanaries?: boolean;
  timeoutMs?: number;
  checkArtifacts?: boolean;
  env?: Record<string, string>;
}

export interface TrapEgressEvent {
  timestamp: string;
  layer: 'fetch' | 'http' | 'https' | 'net' | 'tls' | 'dns' | 'subprocess';
  destination: string;
  port?: number;
  method?: string;
  url?: string;
  blocked: boolean;
  reason: string;
  stackFrame?: string;
  canaryInPayload?: string[];
}

export interface CanaryLeak {
  canaryName: string;
  channel: 'stdout' | 'stderr' | 'egress-payload' | 'artifact-file';
  location: string;
  preview: string;
}

export interface TrapResult {
  tool: 'testfence';
  command: string[];
  cwd: string;
  mode: TrapMode;
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  containmentPassed: boolean;
  egressEvents: TrapEgressEvent[];
  blockedCount: number;
  allowedLoopbackCount: number;
  uniqueRemoteDestinations: string[];
  canaryLeaks: CanaryLeak[];
  scrubbedEnvKeys: string[];
  injectedCanaries: string[];
  newOrModifiedFiles: string[];
  stdout: string;
  stderr: string;
}

export interface SanitizeChange {
  line: number;
  kind: 'email' | 'credential' | 'endpoint' | 'pan' | 'ssn' | 'private-key' | 'db-uri';
  beforePreview: string;
  replacement: string;
}

export interface SanitizeFileResult {
  file: string;
  changed: boolean;
  changeCount: number;
  changes: SanitizeChange[];
  rewrittenContent: string;
}

export interface SanitizeResult {
  tool: 'testfence';
  rootDir: string;
  written: boolean;
  filesScanned: number;
  filesChanged: number;
  totalReplacements: number;
  files: SanitizeFileResult[];
}

export interface DiffResult {
  tool: 'testfence';
  baselinePath: string;
  currentRoot: string;
  added: Finding[];
  resolved: Finding[];
  unchangedCount: number;
  passed: boolean;
}
