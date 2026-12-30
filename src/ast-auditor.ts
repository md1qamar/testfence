import ts from 'typescript';
import {
  detectCredentialsInLine,
  extractHostFromUrl,
  isMetadataAddress,
  isSafeTestHost,
  makeFinding,
} from './shared-patterns.js';
import type { Finding } from './types.js';

const NETWORK_MOCK_INDICATORS = [
  /\bnock\s*\(/,
  /\bnock\.disableNetConnect\s*\(/,
  /\bsetupServer\s*\(/,
  /\bmock\.method\s*\(\s*globalThis\s*,\s*['"`]fetch['"`]/,
  /\bvi\.stubGlobal\s*\(\s*['"`]fetch['"`]/,
  /\bvi\.mock\s*\(/,
  /\bjest\.mock\s*\(/,
  /\bundici\.MockAgent\b/,
  /\bMockAgent\b/,
];

const TELEMETRY_CALLEE_PATTERNS = new Set([
  'Sentry.init',
  'posthog.init',
  'datadogRum.init',
  'datadogLogs.init',
  'mixpanel.init',
  'amplitude.init',
  'AnalyticsBrowser.load',
]);

function getLineCol(sf: ts.SourceFile, pos: number): { line: number; column: number } {
  const lc = sf.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function getCalleeName(expr: ts.LeftHandSideExpression): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = getCalleeName(expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  return '';
}

function extractFirstStringArg(node: ts.Node | undefined): string | null {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  if (ts.isTemplateExpression(node)) {
    return node.head.text;
  }
  if (ts.isNewExpression(node) && getCalleeName(node.expression) === 'URL' && node.arguments?.[0]) {
    return extractFirstStringArg(node.arguments[0]);
  }
  if (ts.isObjectLiteralExpression(node)) {
    for (const prop of node.properties) {
      if (
        ts.isPropertyAssignment(prop) &&
        ts.isIdentifier(prop.name) &&
        (prop.name.text === 'host' || prop.name.text === 'hostname' || prop.name.text === 'url')
      ) {
        return extractFirstStringArg(prop.initializer);
      }
    }
  }
  return null;
}

function hasSafeDisabledOption(arg: ts.Expression | undefined): boolean {
  if (!arg || !ts.isObjectLiteralExpression(arg)) return false;
  for (const prop of arg.properties) {
    if (!ts.isPropertyAssignment(prop) || !ts.isIdentifier(prop.name)) continue;
    if (prop.name.text === 'enabled' && prop.initializer.kind === ts.SyntaxKind.FalseKeyword) {
      return true;
    }
    if (prop.name.text === 'dsn') {
      const val = extractFirstStringArg(prop.initializer);
      if (val !== null) {
        const host = extractHostFromUrl(val);
        if (!val || (host && isSafeTestHost(host))) return true;
      }
    }
    if (prop.name.text === 'url') {
      const val = extractFirstStringArg(prop.initializer);
      if (val !== null) {
        const host = extractHostFromUrl(val);
        if (host && isSafeTestHost(host)) return true;
      }
    }
  }
  return false;
}

function isProcessEnvAccess(node: ts.Node): boolean {
  return (
    ts.isPropertyAccessExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'process' &&
    node.name.text === 'env'
  );
}

function findProcessEnvPos(node: ts.Node): number | null {
  if (isProcessEnvAccess(node)) {
    return node.getStart();
  }
  let found: number | null = null;
  ts.forEachChild(node, (child) => {
    if (found !== null) return;
    if (isProcessEnvAccess(child)) {
      found = child.getStart();
      return;
    }
    found = findProcessEnvPos(child);
  });
  return found;
}

function findWholeProcessEnvSerializationPos(node: ts.CallExpression): number | null {
  const name = getCalleeName(node.expression);
  if (
    name === 'JSON.stringify' ||
    name === 'Object.entries' ||
    name === 'Object.keys' ||
    name === 'Object.values' ||
    name === 'console.log' ||
    name === 'console.error' ||
    name === 'fs.writeFileSync' ||
    name === 'writeFileSync'
  ) {
    for (const arg of node.arguments) {
      if (isProcessEnvAccess(arg)) return arg.getStart();
      if (ts.isCallExpression(arg)) {
        const pos = findProcessEnvPos(arg);
        if (pos !== null) return pos;
      }
    }
  }
  return null;
}

export function auditJsTsTestFile(
  relPath: string,
  content: string,
  allowHosts: string[] = []
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const scriptKind = relPath.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : relPath.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : relPath.endsWith('.ts')
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;

  const sf = ts.createSourceFile(relPath, content, ts.ScriptTarget.Latest, true, scriptKind);
  const fileHasNetworkMock = NETWORK_MOCK_INDICATORS.some((rx) => rx.test(content));
  const reportedEnvPositions = new Set<number>();

  // Scan string literals/comments line-by-line for hardcoded real-format credentials
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i] ?? '';
    const creds = detectCredentialsInLine(lineText, allowHosts);
    for (const c of creds) {
      findings.push(
        makeFinding({
          ruleId: 'TF-CRED-001',
          file: relPath,
          line: i + 1,
          column: c.start + 1,
          message: `${c.label} embedded inside test code`,
          snippet: lineText,
        })
      );
    }
  }

  function evaluateTargetHost(
    targetStr: string | null,
    pos: number,
    callee: string,
    hasMockInFile: boolean
  ): void {
    if (targetStr !== null) {
      // Relative app paths (/api/users, ./data.json) do not target external hosts
      if (targetStr.startsWith('/') || targetStr.startsWith('./') || targetStr.startsWith('../')) {
        return;
      }
      const host =
        extractHostFromUrl(targetStr) ??
        (!targetStr.includes('/') && targetStr.includes('.') ? targetStr.toLowerCase() : null);
      if (host) {
        if (isMetadataAddress(host)) {
          const lc = getLineCol(sf, pos);
          findings.push(
            makeFinding({
              ruleId: 'TF-EGRESS-001',
              severity: 'critical',
              file: relPath,
              line: lc.line,
              column: lc.column,
              message: `Outbound ${callee} call targets cloud metadata endpoint "${host}"`,
              snippet: lines[lc.line - 1] ?? callee,
            })
          );
          return;
        }
        if (isSafeTestHost(host, allowHosts)) return;
        if (hasMockInFile) return;

        const lc = getLineCol(sf, pos);
        findings.push(
          makeFinding({
            ruleId: 'TF-EGRESS-001',
            file: relPath,
            line: lc.line,
            column: lc.column,
            message: `Unmocked outbound ${callee} call targets external host "${host}"`,
            snippet: lines[lc.line - 1] ?? callee,
            metadata: { host, callee },
          })
        );
        return;
      }
    }

    // Dynamic or host-object target without any network mock in file
    if (!hasMockInFile) {
      const lc = getLineCol(sf, pos);
      findings.push(
        makeFinding({
          ruleId: 'TF-EGRESS-001',
          severity: 'medium',
          file: relPath,
          line: lc.line,
          column: lc.column,
          message: `Outbound ${callee} call in test file has no visible mock or loopback target`,
          snippet: lines[lc.line - 1] ?? callee,
          metadata: { callee },
        })
      );
    }
  }

  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node)) {
      const callee = getCalleeName(node.expression);

      // TF-EGRESS-002: nock.enableNetConnect() or msw bypass
      if (callee === 'nock.enableNetConnect') {
        const arg0 = extractFirstStringArg(node.arguments[0]);
        if (!arg0 || !isSafeTestHost(arg0, allowHosts)) {
          const lc = getLineCol(sf, node.getStart(sf));
          findings.push(
            makeFinding({
              ruleId: 'TF-EGRESS-002',
              file: relPath,
              line: lc.line,
              column: lc.column,
              message: 'nock.enableNetConnect() permits unmocked outbound network calls from tests',
              snippet: lines[lc.line - 1] ?? callee,
            })
          );
        }
      }

      if (callee === 'server.listen' || callee.endsWith('.listen')) {
        const arg0 = node.arguments[0];
        if (arg0 && ts.isObjectLiteralExpression(arg0)) {
          for (const prop of arg0.properties) {
            if (
              ts.isPropertyAssignment(prop) &&
              ts.isIdentifier(prop.name) &&
              prop.name.text === 'onUnhandledRequest' &&
              extractFirstStringArg(prop.initializer) === 'bypass'
            ) {
              const lc = getLineCol(sf, prop.getStart(sf));
              findings.push(
                makeFinding({
                  ruleId: 'TF-EGRESS-002',
                  file: relPath,
                  line: lc.line,
                  column: lc.column,
                  message: 'MSW onUnhandledRequest: "bypass" allows unmocked outbound HTTP requests',
                  snippet: lines[lc.line - 1] ?? 'onUnhandledRequest: bypass',
                })
              );
            }
          }
        }
      }

      // TF-EGRESS-003: Live telemetry init
      if (TELEMETRY_CALLEE_PATTERNS.has(callee) || callee === 'OTLPTraceExporter') {
        if (!hasSafeDisabledOption(node.arguments[0])) {
          const lc = getLineCol(sf, node.getStart(sf));
          findings.push(
            makeFinding({
              ruleId: 'TF-EGRESS-003',
              file: relPath,
              line: lc.line,
              column: lc.column,
              message: `Telemetry/analytics SDK "${callee}" initialized without disabled/loopback test guard`,
              snippet: lines[lc.line - 1] ?? callee,
            })
          );
        }
      }

      // TF-EGRESS-004: Whole process.env serialization / dump
      const envDumpPos = findWholeProcessEnvSerializationPos(node);
      if (envDumpPos !== null && !reportedEnvPositions.has(envDumpPos)) {
        reportedEnvPositions.add(envDumpPos);
        const lc = getLineCol(sf, node.getStart(sf));
        findings.push(
          makeFinding({
            ruleId: 'TF-EGRESS-004',
            file: relPath,
            line: lc.line,
            column: lc.column,
            message: 'Entire process.env object serialized or emitted inside test code',
            snippet: lines[lc.line - 1] ?? callee,
          })
        );
      }

      // TF-EGRESS-001: HTTP / Socket / DNS / Subprocess egress
      if (
        callee === 'fetch' ||
        callee === 'globalThis.fetch' ||
        callee === 'axios' ||
        /^axios\.(get|post|put|patch|delete|request)$/.test(callee) ||
        /^(?:http|https)\.(request|get)$/.test(callee) ||
        /^net\.(connect|createConnection)$/.test(callee) ||
        callee === 'tls.connect' ||
        /^dns\.(lookup|resolve|resolve4|resolve6)$/.test(callee)
      ) {
        const target = extractFirstStringArg(node.arguments[0]);
        evaluateTargetHost(target, node.getStart(sf), callee, fileHasNetworkMock);
      }

      if (
        callee === 'exec' ||
        callee === 'execSync' ||
        callee === 'child_process.exec' ||
        callee === 'child_process.execSync'
      ) {
        const cmd = extractFirstStringArg(node.arguments[0]);
        if (cmd && /\b(?:curl|wget|nc|ncat|ssh|scp)\b/i.test(cmd)) {
          const urlMatch = cmd.match(/https?:\/\/[^\s"'`]+/i);
          const host = urlMatch ? extractHostFromUrl(urlMatch[0]) : null;
          if (!host || !isSafeTestHost(host, allowHosts)) {
            const lc = getLineCol(sf, node.getStart(sf));
            findings.push(
              makeFinding({
                ruleId: 'TF-EGRESS-001',
                file: relPath,
                line: lc.line,
                column: lc.column,
                message: `Shell command invokes network binary (${cmd.slice(0, 60)}) in test code`,
                snippet: lines[lc.line - 1] ?? cmd,
              })
            );
          }
        }
      }
    }

    if (ts.isNewExpression(node)) {
      const callee = getCalleeName(node.expression);
      if (callee === 'WebSocket' || callee === 'globalThis.WebSocket') {
        const target = extractFirstStringArg(node.arguments?.[0]);
        evaluateTargetHost(target, node.getStart(sf), 'new WebSocket', fileHasNetworkMock);
      }
      if (callee === 'OTLPTraceExporter' || callee === 'OTLPMetricExporter') {
        if (!hasSafeDisabledOption(node.arguments?.[0])) {
          const lc = getLineCol(sf, node.getStart(sf));
          findings.push(
            makeFinding({
              ruleId: 'TF-EGRESS-003',
              file: relPath,
              line: lc.line,
              column: lc.column,
              message: `Remote OTLP exporter "${callee}" configured without loopback URL`,
              snippet: lines[lc.line - 1] ?? callee,
            })
          );
        }
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);
  return findings;
}

/**
 * Comment- and string-aware static auditor for Python test files (pytest / unittest / conftest.py).
 */
export function auditPythonTestFile(
  relPath: string,
  content: string,
  allowHosts: string[] = []
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const hasPythonMock = /\b(?:responses\.|httpretty|respx|pytest_httpserver|unittest\.mock\.patch|monkeypatch\.setattr)\b/.test(
    content
  );

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Credentials
    for (const c of detectCredentialsInLine(line, allowHosts)) {
      findings.push(
        makeFinding({
          ruleId: 'TF-CRED-001',
          file: relPath,
          line: i + 1,
          column: c.start + 1,
          message: `${c.label} embedded inside Python test file`,
          snippet: line,
        })
      );
    }

    // os.environ wholesale dump
    if (/\b(?:json\.dumps|print|write)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b/.test(line)) {
      findings.push(
        makeFinding({
          ruleId: 'TF-EGRESS-004',
          file: relPath,
          line: i + 1,
          column: 1,
          message: 'Entire os.environ dictionary serialized or emitted in test code',
          snippet: line,
        })
      );
    }

    // Unmocked Python HTTP/socket calls
    const callMatch = line.match(
      /\b(requests\.(?:get|post|put|patch|delete|request)|httpx\.(?:get|post|put|Client)|urllib\.request\.urlopen|socket\.create_connection)\s*\(\s*(['"`])([^'"`]+)\2/
    );
    if (callMatch) {
      const callee = callMatch[1]!;
      const target = callMatch[3]!;
      const host = extractHostFromUrl(target);
      if (host && isMetadataAddress(host)) {
        findings.push(
          makeFinding({
            ruleId: 'TF-EGRESS-001',
            severity: 'critical',
            file: relPath,
            line: i + 1,
            column: (callMatch.index ?? 0) + 1,
            message: `Python ${callee} targets cloud metadata IP "${host}"`,
            snippet: line,
          })
        );
      } else if (host && !isSafeTestHost(host, allowHosts) && !hasPythonMock) {
        findings.push(
          makeFinding({
            ruleId: 'TF-EGRESS-001',
            file: relPath,
            line: i + 1,
            column: (callMatch.index ?? 0) + 1,
            message: `Unmocked Python ${callee} targets external host "${host}"`,
            snippet: line,
            metadata: { host, callee },
          })
        );
      }
    }
  }

  return findings;
}
