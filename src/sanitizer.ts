import fs from 'node:fs';
import path from 'node:path';
import { discoverWorkspaceFiles } from './scanner.js';
import {
  detectCredentialsInLine,
  detectPiiInLine,
  detectUnsafeEmailsInLine,
  detectUnsafeEndpointsInLine,
} from './shared-patterns.js';
import type { SanitizeChange, SanitizeFileResult, SanitizeResult } from './types.js';

function applyReplacements(
  line: string,
  replacements: Array<{ start: number; end: number; replacement: string; kind: SanitizeChange['kind'] }>,
  lineNumber: number,
  changesOut: SanitizeChange[]
): string {
  if (replacements.length === 0) return line;
  // Sort descending by start offset, deduplicate overlaps
  const sorted = [...replacements].sort((a, b) => b.start - a.start);
  let out = line;
  let lastStart = Number.POSITIVE_INFINITY;
  const lineChanges: SanitizeChange[] = [];

  for (const r of sorted) {
    if (r.end > lastStart) continue;
    lastStart = r.start;
    const before = out.slice(r.start, r.end);
    lineChanges.push({
      line: lineNumber,
      kind: r.kind,
      beforePreview: before.length > 10 ? `${before.slice(0, 6)}...` : before,
      replacement: r.replacement,
    });
    out = `${out.slice(0, r.start)}${r.replacement}${out.slice(r.end)}`;
  }
  lineChanges.reverse();
  changesOut.push(...lineChanges);
  return out;
}

export function sanitizeContent(content: string, allowHosts: string[] = []): {
  rewritten: string;
  changes: SanitizeChange[];
} {
  const lines = content.split(/\r?\n/);
  const changes: SanitizeChange[] = [];
  let seqEmail = 1;
  let seqCred = 1;
  let seqHost = 1;

  const rewrittenLines = lines.map((line, idx) => {
    const lineNumber = idx + 1;
    const replacements: Array<{
      start: number;
      end: number;
      replacement: string;
      kind: SanitizeChange['kind'];
    }> = [];

    for (const c of detectCredentialsInLine(line, allowHosts)) {
      if (c.kind === 'db-uri') {
        const sanitizedUri = c.matchText.replace(
          /^([a-z0-9+]+:\/\/[^:\s/@]+:)([^@\s/]+)(@)([^\s/:]+)/i,
          '$1test_dummy_pw$3localhost'
        );
        replacements.push({
          start: c.start,
          end: c.end,
          replacement: sanitizedUri,
          kind: 'db-uri',
        });
      } else if (c.kind === 'private-key') {
        replacements.push({
          start: c.start,
          end: c.end,
          replacement: 'TEST_DUMMY_PRIVATE_KEY_HEADER_REDACTED',
          kind: 'private-key',
        });
      } else {
        replacements.push({
          start: c.start,
          end: c.end,
          replacement: `test_dummy_secret_${String(seqCred++).padStart(3, '0')}`,
          kind: 'credential',
        });
      }
    }

    for (const ep of detectUnsafeEndpointsInLine(line, allowHosts)) {
      const replacement = ep.isMetadataIp
        ? '192.0.2.1'
        : `https://mock-${String(seqHost++).padStart(2, '0')}.example.invalid`;
      replacements.push({
        start: ep.start,
        end: ep.end,
        replacement,
        kind: 'endpoint',
      });
    }

    for (const em of detectUnsafeEmailsInLine(line, allowHosts)) {
      replacements.push({
        start: em.start,
        end: em.end,
        replacement: `user_${String(seqEmail++).padStart(3, '0')}@example.invalid`,
        kind: 'email',
      });
    }

    for (const pii of detectPiiInLine(line)) {
      replacements.push({
        start: pii.start,
        end: pii.end,
        replacement: pii.kind === 'pan' ? '4000000000000002' : '000-00-0000',
        kind: pii.kind,
      });
    }

    return applyReplacements(line, replacements, lineNumber, changes);
  });

  return {
    rewritten: rewrittenLines.join('\n'),
    changes,
  };
}

export function sanitizeWorkspaceFixtures(options: {
  rootDir: string;
  write?: boolean;
  allowHosts?: string[];
  ignorePaths?: string[];
}): SanitizeResult {
  const rootDir = path.resolve(options.rootDir);
  const write = options.write ?? false;
  const allowHosts = options.allowHosts ?? [];
  const discovered = discoverWorkspaceFiles(rootDir, options.ignorePaths ?? []).filter(
    (f) => f.kind === 'fixture' || f.kind === 'env-test'
  );

  const fileResults: SanitizeFileResult[] = [];
  let filesChanged = 0;
  let totalReplacements = 0;

  for (const file of discovered) {
    const raw = fs.readFileSync(file.absPath, 'utf8');
    const { rewritten, changes } = sanitizeContent(raw, allowHosts);
    const changed = changes.length > 0 && rewritten !== raw;
    if (changed) {
      filesChanged++;
      totalReplacements += changes.length;
      if (write) {
        fs.writeFileSync(file.absPath, rewritten, 'utf8');
      }
    }
    fileResults.push({
      file: file.relPath,
      changed,
      changeCount: changes.length,
      changes,
      rewrittenContent: rewritten,
    });
  }

  return {
    tool: 'testfence',
    rootDir,
    written: write,
    filesScanned: discovered.length,
    filesChanged,
    totalReplacements,
    files: fileResults,
  };
}

export function generateGuardTemplate(target: 'node' | 'python'): {
  filename: string;
  content: string;
} {
  if (target === 'python') {
    return {
      filename: 'conftest.py',
      content: `import socket
import pytest


@pytest.fixture(autouse=True, scope="session")
def _testfence_block_external_egress():
    orig_create_connection = socket.create_connection

    def guarded_create_connection(address, *args, **kwargs):
        host = address[0] if isinstance(address, (tuple, list)) and address else ""
        norm = str(host).lower().strip("[]")
        if norm not in ("localhost", "127.0.0.1", "::1") and not norm.endswith(".localhost"):
            raise PermissionError(f"testfence guard blocked external socket connection to {host}")
        return orig_create_connection(address, *args, **kwargs)

    socket.create_connection = guarded_create_connection
    yield
    socket.create_connection = orig_create_connection
`,
    };
  }

  return {
    filename: 'test-egress-guard.mjs',
    content: `import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

const ALLOWED = new Set(['localhost', '127.0.0.1', '::1', '::ffff:127.0.0.1']);

function assertLoopback(host, layer) {
  const clean = String(host || 'localhost').toLowerCase().replace(/^\\[|\\]$/g, '');
  if (!ALLOWED.has(clean) && !clean.endsWith('.localhost')) {
    throw new Error(\`testfence guard blocked outbound \${layer} call to "\${clean}"\`);
  }
}

if (typeof globalThis.fetch === 'function') {
  const origFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async (input, init) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url || '';
    if (/^https?:\\/\\//i.test(raw)) {
      assertLoopback(new URL(raw).hostname, 'fetch');
    }
    return origFetch(input, init);
  };
}

for (const [layer, mod] of [['http', http], ['https', https]]) {
  const origReq = mod.request.bind(mod);
  mod.request = function (...args) {
    const first = args[0];
    const host =
      typeof first === 'string' || first instanceof URL
        ? new URL(String(first)).hostname
        : first?.hostname || first?.host || 'localhost';
    assertLoopback(String(host).split(':')[0], layer);
    return origReq(...args);
  };
}

const origConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = args[0];
  if (typeof first === 'object' && first && !first.path) {
    assertLoopback(first.host || first.hostname || 'localhost', 'net');
  }
  return origConnect.apply(this, args);
};
`,
  };
}
