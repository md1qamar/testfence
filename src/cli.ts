#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runDemo } from './demo.js';
import { auditWorkspace, diffAuditResults, TOOL_VERSION } from './engine.js';
import {
  formatAuditHtml,
  formatAuditSarif,
  formatAuditText,
  formatDiffText,
  formatSanitizeText,
  formatTrapText,
} from './report.js';
import { RULE_CATALOG } from './rules.js';
import { generateGuardTemplate, sanitizeWorkspaceFixtures } from './sanitizer.js';
import { runEgressTrap } from './trap.js';
import type { AuditResult, Severity, TrapMode } from './types.js';

function printHelp(): string {
  return `testfence v${TOOL_VERSION} — Testing-Environment Exfiltration Auditor & Live Egress Trap

Usage:
  testfence audit [dir] [options]        Audit tests, fixtures, .env.test*, compose, and CI workflows
  testfence trap [options] -- <cmd...>   Run command inside live Node/Python egress & canary trap
  testfence sanitize [dir] [options]     Scrub real credentials, PII, and prod URLs from test fixtures
  testfence diff <baseline.json> [dir]   Compare current audit against baseline JSON report
  testfence init-guard [options]         Emit a drop-in loopback-only egress guard for Node or pytest
  testfence demo [--no-color]            Run self-contained offline exfiltration & containment demo
  testfence rules                        List all TF-* rules and remediations

Audit options:
  --format <text|json|sarif|html>        Output format (default: text)
  --out <path>                           Write report to file instead of stdout
  --fail-on <critical|high|medium|low|none>  Minimum severity to fail exit code (default: high)
  --min-score <0-100>                    Minimum containment score (default: 70)
  --allow-host <host>                    Allow an extra host or *.domain (repeatable)
  --ignore <path>                        Ignore relative path or glob (repeatable)
  --no-color                             Disable ANSI colors

Trap options:
  --mode <block|audit>                   Block remote egress (default) or audit without blocking
  --cwd <dir>                            Working directory for trapped command
  --allow-host <host>                    Allow an extra non-loopback host (repeatable)
  --no-scrub-env                         Keep host sensitive env vars instead of scrubbing
  --no-canaries                          Skip injecting synthetic canary secrets
  --timeout-ms <ms>                      Kill child process after timeout (default: 30000)
  --format <text|json>                   Output format (default: text)

Sanitize / Guard options:
  --write                                Apply changes in-place (default: dry-run preview)
  --target <node|python>                 Guard template target (default: node)
  --out <path>                           Write generated guard file path
`;
}

function parseFlagList(args: string[]): {
  positionals: string[];
  flags: Map<string, string[]>;
  booleans: Set<string>;
  afterDashDash: string[];
} {
  const dashIdx = args.indexOf('--');
  const mainArgs = dashIdx === -1 ? args : args.slice(0, dashIdx);
  const afterDashDash = dashIdx === -1 ? [] : args.slice(dashIdx + 1);

  const positionals: string[] = [];
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();

  const valueFlags = new Set([
    '--format',
    '--out',
    '--fail-on',
    '--min-score',
    '--allow-host',
    '--ignore',
    '--mode',
    '--cwd',
    '--timeout-ms',
    '--target',
    '--only',
    '--skip',
  ]);

  for (let i = 0; i < mainArgs.length; i++) {
    const token = mainArgs[i]!;
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        const key = token.slice(0, eqIdx);
        const val = token.slice(eqIdx + 1);
        const arr = flags.get(key) ?? [];
        arr.push(val);
        flags.set(key, arr);
      } else if (valueFlags.has(token)) {
        const next = mainArgs[++i];
        if (next === undefined) {
          throw new Error(`Missing value for flag ${token}`);
        }
        const arr = flags.get(token) ?? [];
        arr.push(next);
        flags.set(token, arr);
      } else {
        booleans.add(token);
      }
    } else if (token === '-h') {
      booleans.add('--help');
    } else if (token === '-v') {
      booleans.add('--version');
    } else {
      positionals.push(token);
    }
  }

  return { positionals, flags, booleans, afterDashDash };
}

function writeOrPrint(output: string, outPath?: string): void {
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(path.resolve(outPath), output, 'utf8');
  } else {
    process.stdout.write(`${output}\n`);
  }
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(printHelp());
    return 0;
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return 0;
  }

  const command = argv[0]!;
  const rest = argv.slice(1);
  const parsed = parseFlagList(rest);
  const useColor = !parsed.booleans.has('--no-color') && process.stdout.isTTY === true;
  const format = parsed.flags.get('--format')?.[0] ?? 'text';
  const outPath = parsed.flags.get('--out')?.[0];
  const allowHosts = parsed.flags.get('--allow-host') ?? [];
  const ignorePaths = parsed.flags.get('--ignore') ?? [];

  if (command === 'rules') {
    if (format === 'json') {
      writeOrPrint(JSON.stringify(RULE_CATALOG, null, 2), outPath);
    } else {
      const lines = RULE_CATALOG.map(
        (r) => `${r.id} [${r.severity.toUpperCase()}] (${r.cwe}) — ${r.title}\n  ${r.description}\n  fix: ${r.remediation}`
      );
      writeOrPrint(lines.join('\n\n'), outPath);
    }
    return 0;
  }

  if (command === 'demo') {
    const output = await runDemo(useColor);
    writeOrPrint(output, outPath);
    return 0;
  }

  if (command === 'audit') {
    const rootDir = parsed.positionals[0] ?? '.';
    const failOn = (parsed.flags.get('--fail-on')?.[0] ?? 'high') as Severity | 'none';
    const minScoreRaw = parsed.flags.get('--min-score')?.[0];
    const minScore = minScoreRaw !== undefined ? Number(minScoreRaw) : 70;
    const onlyRules = parsed.flags.get('--only') ?? [];
    const skipRules = parsed.flags.get('--skip') ?? [];

    const result = auditWorkspace({
      rootDir,
      failOn,
      minScore,
      allowHosts,
      ignorePaths,
      onlyRules,
      skipRules,
    });

    const rendered =
      format === 'json'
        ? JSON.stringify(result, null, 2)
        : format === 'sarif'
          ? formatAuditSarif(result)
          : format === 'html'
            ? formatAuditHtml(result)
            : formatAuditText(result, useColor);

    writeOrPrint(rendered, outPath);
    return result.summary.passed ? 0 : 1;
  }

  if (command === 'trap') {
    const cmdTokens =
      parsed.afterDashDash.length > 0 ? parsed.afterDashDash : parsed.positionals;
    if (cmdTokens.length === 0) {
      throw new Error('trap requires a command after `--`, e.g. `testfence trap -- node test.mjs`');
    }

    const mode = (parsed.flags.get('--mode')?.[0] ?? 'block') as TrapMode;
    const cwd = parsed.flags.get('--cwd')?.[0] ?? process.cwd();
    const timeoutRaw = parsed.flags.get('--timeout-ms')?.[0];
    const timeoutMs = timeoutRaw ? Number(timeoutRaw) : 30_000;

    const result = await runEgressTrap({
      command: cmdTokens,
      cwd,
      mode,
      allowHosts,
      scrubHostEnv: !parsed.booleans.has('--no-scrub-env'),
      injectCanaries: !parsed.booleans.has('--no-canaries'),
      timeoutMs,
    });

    const rendered =
      format === 'json' ? JSON.stringify(result, null, 2) : formatTrapText(result, useColor);
    writeOrPrint(rendered, outPath);
    return result.containmentPassed && result.exitCode === 0 ? 0 : 1;
  }

  if (command === 'sanitize') {
    const rootDir = parsed.positionals[0] ?? '.';
    const write = parsed.booleans.has('--write');
    const result = sanitizeWorkspaceFixtures({
      rootDir,
      write,
      allowHosts,
      ignorePaths,
    });
    const rendered =
      format === 'json' ? JSON.stringify(result, null, 2) : formatSanitizeText(result, useColor);
    writeOrPrint(rendered, outPath);
    return 0;
  }

  if (command === 'diff') {
    const baselinePath = parsed.positionals[0];
    if (!baselinePath) {
      throw new Error('diff requires a baseline JSON file path');
    }
    const rootDir = parsed.positionals[1] ?? '.';
    const failOn = (parsed.flags.get('--fail-on')?.[0] ?? 'high') as Severity | 'none';
    const baseline = JSON.parse(fs.readFileSync(path.resolve(baselinePath), 'utf8')) as AuditResult;
    const current = auditWorkspace({ rootDir, failOn, allowHosts, ignorePaths });
    const diff = diffAuditResults(baseline, current, baselinePath, failOn);
    const rendered =
      format === 'json' ? JSON.stringify(diff, null, 2) : formatDiffText(diff, useColor);
    writeOrPrint(rendered, outPath);
    return diff.passed ? 0 : 1;
  }

  if (command === 'init-guard') {
    const target = (parsed.flags.get('--target')?.[0] ?? 'node') as 'node' | 'python';
    const tpl = generateGuardTemplate(target);
    const targetOut = outPath ?? tpl.filename;
    writeOrPrint(tpl.content, targetOut);
    process.stderr.write(`Generated ${target} test-egress guard at ${path.resolve(targetOut)}\n`);
    return 0;
  }

  throw new Error(`Unknown command "${command}". Run \`testfence --help\` for usage.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exit(code);
    })
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`testfence error: ${msg}\n`);
      process.exit(2);
    });
}
