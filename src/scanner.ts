import fs from 'node:fs';
import path from 'node:path';
import type { FileKind, ScannedFile } from './types.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.pytest_cache',
  '.mypy_cache',
  '.next',
  '.nuxt',
  '.testfence',
]);

const MAX_FILE_BYTES = 1024 * 1024;

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx']);
const FIXTURE_EXTS = new Set(['.json', '.ndjson', '.jsonl', '.csv', '.sql', '.txt', '.snap', '.xml']);
const YAML_EXTS = new Set(['.yml', '.yaml']);

function toPosix(relPath: string): string {
  return relPath.replace(/\\/g, '/');
}

function isUnderTestDir(posixRel: string): boolean {
  return /(^|\/)(test|tests|__tests__|spec|specs|e2e|integration|__mocks__|__fixtures__|fixtures|seeds|test-data|testdata|mock|mocks)(\/|$)/i.test(
    posixRel
  );
}

function isFixtureDir(posixRel: string): boolean {
  return /(^|\/)(__fixtures__|fixtures|seeds|test-data|testdata|__snapshots__|snapshots|__mocks__|mocks)(\/|$)/i.test(
    posixRel
  );
}

function isTestCodeFilename(baseLower: string): boolean {
  return (
    /\.(test|spec|e2e)\.(ts|tsx|js|mjs|cjs|jsx)$/i.test(baseLower) ||
    /^(setup|teardown|global-setup|global-teardown|test-helper|test-utils)\.(ts|js|mjs|cjs)$/i.test(baseLower)
  );
}

function isPythonTestFile(posixRel: string, baseLower: string): boolean {
  if (!baseLower.endsWith('.py')) return false;
  return (
    /^test_.*\.py$/.test(baseLower) ||
    /_test\.py$/.test(baseLower) ||
    baseLower === 'conftest.py' ||
    isUnderTestDir(posixRel)
  );
}

function isTestConfigFilename(baseLower: string): boolean {
  return (
    /^(vitest|jest|playwright|cypress)\.config\.(ts|js|mjs|cjs)$/i.test(baseLower) ||
    baseLower === 'pytest.ini' ||
    baseLower === '.nycrc' ||
    baseLower === '.nycrc.json'
  );
}

function isTestEnvFilename(baseLower: string): boolean {
  return /^\.env\.(test|testing|ci|staging|e2e|local)(\..*)?$/i.test(baseLower);
}

function isCiWorkflowPath(posixRel: string): boolean {
  return (
    /^\.github\/workflows\/[^/]+\.(yml|yaml)$/i.test(posixRel) ||
    posixRel === '.gitlab-ci.yml' ||
    posixRel === '.circleci/config.yml'
  );
}

function isComposeFilename(baseLower: string): boolean {
  return /^(docker-)?compose(\.[a-z0-9_-]+)?\.(yml|yaml)$/i.test(baseLower);
}

export function classifyFile(posixRel: string): FileKind | null {
  const baseLower = path.posix.basename(posixRel).toLowerCase();
  const ext = path.posix.extname(baseLower);

  if (isCiWorkflowPath(posixRel)) {
    return 'ci-workflow';
  }
  if (isComposeFilename(baseLower)) {
    return 'compose';
  }
  if (isTestEnvFilename(baseLower)) {
    return 'env-test';
  }
  if (isTestConfigFilename(baseLower)) {
    return 'test-config';
  }
  if (isPythonTestFile(posixRel, baseLower)) {
    return 'test-py';
  }
  if (JS_TS_EXTS.has(ext) && (isTestCodeFilename(baseLower) || isUnderTestDir(posixRel))) {
    return 'test-js';
  }
  if (
    FIXTURE_EXTS.has(ext) &&
    (isFixtureDir(posixRel) || isUnderTestDir(posixRel) || /\.(fixture|seed|mock|snap)\./i.test(baseLower))
  ) {
    return 'fixture';
  }
  if (YAML_EXTS.has(ext) && (isFixtureDir(posixRel) || isUnderTestDir(posixRel))) {
    return 'fixture';
  }

  return null;
}

function matchesIgnorePattern(posixRel: string, ignorePatterns: string[]): boolean {
  for (const pattern of ignorePatterns) {
    const norm = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
    if (!norm) continue;
    if (posixRel === norm || posixRel.startsWith(`${norm.replace(/\/$/, '')}/`)) {
      return true;
    }
    if (norm.includes('*')) {
      const escaped = norm.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      if (new RegExp(`^${escaped}$`, 'i').test(posixRel)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Recursively discovers test, fixture, env, CI workflow, and compose files inside rootDir.
 */
export function discoverWorkspaceFiles(rootDir: string, ignorePaths: string[] = []): ScannedFile[] {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Directory does not exist: ${resolvedRoot}`);
  }

  const results: ScannedFile[] = [];

  function walk(currentDir: string): void {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      if (entry.isSymbolicLink()) continue;

      const absPath = path.join(currentDir, entry.name);
      const posixRel = toPosix(path.relative(resolvedRoot, absPath));

      if (matchesIgnorePattern(posixRel, ignorePaths)) continue;

      if (entry.isDirectory()) {
        walk(absPath);
        continue;
      }
      if (!entry.isFile()) continue;

      const kind = classifyFile(posixRel);
      if (!kind) continue;

      const stat = fs.statSync(absPath);
      if (stat.size > MAX_FILE_BYTES) continue;

      results.push({
        absPath,
        relPath: posixRel,
        kind,
        sizeBytes: stat.size,
      });
    }
  }

  walk(resolvedRoot);
  return results;
}
