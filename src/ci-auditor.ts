import { makeFinding } from './shared-patterns.js';
import type { Finding } from './types.js';
import { getMapChild, getStringValue, parseYamlWithLines, type YamlNode } from './yaml-parser.js';

const UNTRUSTED_GHA_EXPRESSIONS = [
  /\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body)|issue\.(?:title|body)|comment\.body|discussion\.(?:title|body)|review\.body|head_commit\.message|commits\[\d+\]\.message)[^}]*\}\}/i,
  /\$\{\{\s*github\.head_ref\s*\}\}/i,
];

const SENSITIVE_HOST_MOUNT_PATHS = [
  '/.ssh',
  '/.aws',
  '/.kube',
  '/.docker',
  '/.gnupg',
  '/var/run/docker.sock',
  '~/.ssh',
  '~/.aws',
  '~/.kube',
  '~/.npmrc',
  '/etc/shadow',
];

function collectTriggerNames(onNode: YamlNode | undefined): Set<string> {
  const names = new Set<string>();
  if (!onNode) return names;
  if (onNode.kind === 'scalar' && typeof onNode.value === 'string') {
    names.add(onNode.value);
  } else if (onNode.kind === 'seq' && onNode.seq) {
    for (const item of onNode.seq) {
      const s = getStringValue(item);
      if (s) names.add(s);
    }
  } else if (onNode.kind === 'map' && onNode.map) {
    for (const key of onNode.map.keys()) {
      names.add(key);
    }
  }
  return names;
}

function isDangerousArtifactPath(p: string): boolean {
  const norm = p.trim().replace(/^['"]|['"]$/g, '');
  return (
    norm === '.' ||
    norm === './' ||
    norm === '*' ||
    norm === '**' ||
    norm.includes('.env') ||
    norm.includes('.ssh') ||
    norm.includes('.aws')
  );
}

export function auditCiWorkflowFile(relPath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const root = parseYamlWithLines(content);

  const onNode = getMapChild(root, 'on');
  const triggers = collectTriggerNames(onNode);
  const isUntrustedPrTrigger =
    triggers.has('pull_request_target') || triggers.has('workflow_run');

  // Check top-level permissions
  const topPerm = getMapChild(root, 'permissions');
  if (topPerm && getStringValue(topPerm) === 'write-all') {
    findings.push(
      makeFinding({
        ruleId: 'TF-CI-002',
        file: relPath,
        line: topPerm.line,
        column: topPerm.column,
        message: 'Workflow grants `permissions: write-all`, expanding token exfiltration blast radius',
        snippet: lines[topPerm.line - 1] ?? 'permissions: write-all',
      })
    );
  }

  const jobsNode = getMapChild(root, 'jobs');
  if (!jobsNode || jobsNode.kind !== 'map' || !jobsNode.map) {
    return findings;
  }

  for (const [jobName, jobNode] of jobsNode.map.entries()) {
    if (jobNode.kind !== 'map' || !jobNode.map) continue;

    const jobPerm = getMapChild(jobNode, 'permissions');
    if (jobPerm && getStringValue(jobPerm) === 'write-all') {
      findings.push(
        makeFinding({
          ruleId: 'TF-CI-002',
          file: relPath,
          line: jobPerm.line,
          column: jobPerm.column,
          message: `Job "${jobName}" grants \`permissions: write-all\``,
          snippet: lines[jobPerm.line - 1] ?? 'permissions: write-all',
        })
      );
    }

    const stepsNode = getMapChild(jobNode, 'steps');
    if (!stepsNode || stepsNode.kind !== 'seq' || !stepsNode.seq) continue;

    let checksOutPrHead = false;
    let hasCheckoutStep = false;
    let checkoutPersistCredsFalse = false;
    let hasSecretsInJob = /secrets\.[A-Z0-9_]+/.test(content);

    for (const step of stepsNode.seq) {
      if (step.kind !== 'map' || !step.map) continue;
      const uses = getStringValue(getMapChild(step, 'uses')) ?? '';
      const withNode = getMapChild(step, 'with');
      const runNode = getMapChild(step, 'run');
      const runText = getStringValue(runNode);

      if (uses.startsWith('actions/checkout')) {
        hasCheckoutStep = true;
        const refVal = getStringValue(getMapChild(withNode, 'ref')) ?? '';
        const persistVal = getMapChild(withNode, 'persist-credentials');
        if (persistVal?.kind === 'scalar' && persistVal.value === false) {
          checkoutPersistCredsFalse = true;
        }
        if (/github\.event\.pull_request\.head\.(ref|sha)|github\.head_ref/.test(refVal)) {
          checksOutPrHead = true;
          if (isUntrustedPrTrigger) {
            findings.push(
              makeFinding({
                ruleId: 'TF-CI-001',
                file: relPath,
                line: withNode?.line ?? step.line,
                column: step.column,
                message: `Job "${jobName}" uses ${[...triggers].join('/')} and checks out untrusted PR head (${refVal})`,
                snippet: lines[(withNode?.line ?? step.line) - 1] ?? refVal,
              })
            );
          }
        }
        if (isUntrustedPrTrigger && !checkoutPersistCredsFalse) {
          findings.push(
            makeFinding({
              ruleId: 'TF-CI-002',
              file: relPath,
              line: step.line,
              column: step.column,
              message: `actions/checkout in ${[...triggers].join('/')} job "${jobName}" leaves persist-credentials enabled`,
              snippet: lines[step.line - 1] ?? uses,
            })
          );
        }
      }

      if (uses.startsWith('actions/upload-artifact')) {
        const artifactPathNode = getMapChild(withNode, 'path');
        const artifactPath = getStringValue(artifactPathNode) ?? '';
        const pathEntries =
          artifactPathNode?.kind === 'seq' && artifactPathNode.seq
            ? artifactPathNode.seq.map((n) => getStringValue(n) ?? '').filter(Boolean)
            : artifactPath
              ? artifactPath.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
              : [];
        for (const p of pathEntries) {
          if (isDangerousArtifactPath(p)) {
            findings.push(
              makeFinding({
                ruleId: 'TF-CI-002',
                severity: hasSecretsInJob ? 'critical' : 'high',
                file: relPath,
                line: artifactPathNode?.line ?? step.line,
                column: step.column,
                message: `actions/upload-artifact in job "${jobName}" archives broad or sensitive path "${p}"`,
                snippet: lines[(artifactPathNode?.line ?? step.line) - 1] ?? p,
              })
            );
          }
        }
      }

      if (runText && runNode) {
        for (const rx of UNTRUSTED_GHA_EXPRESSIONS) {
          const match = runText.match(rx);
          if (match) {
            findings.push(
              makeFinding({
                ruleId: 'TF-CI-003',
                file: relPath,
                line: runNode.line,
                column: runNode.column,
                message: `Untrusted GitHub expression "${match[0]}" interpolated directly inside shell run script`,
                snippet: match[0],
              })
            );
          }
        }

        if (/\b(?:printenv|env\b|set\b)\s*(?:>|\|)/.test(runText) || /\bGITHUB_ENV\b.*secrets\./.test(runText)) {
          findings.push(
            makeFinding({
              ruleId: 'TF-EGRESS-004',
              file: relPath,
              line: runNode.line,
              column: runNode.column,
              message: `Shell step in job "${jobName}" pipes or writes full environment variables`,
              snippet: lines[runNode.line - 1] ?? 'env dump',
            })
          );
        }
      }
    }

    if (isUntrustedPrTrigger && hasCheckoutStep && !checksOutPrHead && hasSecretsInJob && !topPerm && !jobPerm) {
      findings.push(
        makeFinding({
          ruleId: 'TF-CI-002',
          severity: 'medium',
          file: relPath,
          line: jobNode.line,
          column: jobNode.column,
          message: `Job "${jobName}" uses ${[...triggers].join('/')} with secrets and lacks explicit minimal \`permissions\``,
          snippet: lines[jobNode.line - 1] ?? jobName,
        })
      );
    }
  }

  return findings;
}

export function auditComposeFile(relPath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  const root = parseYamlWithLines(content);

  const servicesNode = getMapChild(root, 'services');
  if (!servicesNode || servicesNode.kind !== 'map' || !servicesNode.map) {
    return findings;
  }

  for (const [svcName, svcNode] of servicesNode.map.entries()) {
    if (svcNode.kind !== 'map' || !svcNode.map) continue;

    // 1. Privileged mode
    const privileged = getMapChild(svcNode, 'privileged');
    if (privileged?.kind === 'scalar' && privileged.value === true) {
      findings.push(
        makeFinding({
          ruleId: 'TF-INFRA-001',
          severity: 'critical',
          file: relPath,
          line: privileged.line,
          column: privileged.column,
          message: `Test service "${svcName}" enables \`privileged: true\``,
          snippet: lines[privileged.line - 1] ?? 'privileged: true',
        })
      );
    }

    // 2. Host network mode
    const netMode = getMapChild(svcNode, 'network_mode');
    if (getStringValue(netMode) === 'host' && netMode) {
      findings.push(
        makeFinding({
          ruleId: 'TF-INFRA-001',
          file: relPath,
          line: netMode.line,
          column: netMode.column,
          message: `Test service "${svcName}" sets \`network_mode: host\`, exposing host loopback services`,
          snippet: lines[netMode.line - 1] ?? 'network_mode: host',
        })
      );
    }

    // 3. Sensitive host volume mounts
    const volumes = getMapChild(svcNode, 'volumes');
    if (volumes?.kind === 'seq' && volumes.seq) {
      for (const vol of volumes.seq) {
        const volStr = getStringValue(vol);
        if (!volStr) continue;
        const lower = volStr.toLowerCase();
        const hit = SENSITIVE_HOST_MOUNT_PATHS.find((p) => lower.includes(p));
        if (hit) {
          findings.push(
            makeFinding({
              ruleId: 'TF-INFRA-001',
              severity: 'critical',
              file: relPath,
              line: vol.line,
              column: vol.column,
              message: `Test service "${svcName}" mounts sensitive host path (${hit})`,
              snippet: lines[vol.line - 1] ?? volStr,
            })
          );
        }
      }
    }

    // 4. Ports exposed on 0.0.0.0 or all interfaces in test compose
    const ports = getMapChild(svcNode, 'ports');
    if (ports?.kind === 'seq' && ports.seq) {
      for (const port of ports.seq) {
        const pStr = getStringValue(port);
        if (!pStr) continue;
        if (pStr.startsWith('0.0.0.0:') || /^\d+:\d+/.test(pStr)) {
          findings.push(
            makeFinding({
              ruleId: 'TF-INFRA-001',
              severity: 'low',
              file: relPath,
              line: port.line,
              column: port.column,
              message: `Test service "${svcName}" binds port "${pStr}" without 127.0.0.1 loopback restriction`,
              snippet: lines[port.line - 1] ?? pStr,
            })
          );
        }
      }
    }
  }

  return findings;
}
