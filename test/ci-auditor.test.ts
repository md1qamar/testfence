import assert from 'node:assert/strict';
import test from 'node:test';
import { auditCiWorkflowFile, auditComposeFile } from '../src/ci-auditor.js';
import { getMapChild, getStringValue, parseYamlWithLines } from '../src/yaml-parser.js';

test('parseYamlWithLines preserves line numbers, nested maps, inline arrays, and block scalars', () => {
  const yml = `
name: CI
on: [push, pull_request]
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: |
          echo "hello"
          npm test
`;
  const tree = parseYamlWithLines(yml);
  assert.equal(getStringValue(getMapChild(tree, 'name')), 'CI');
  const onNode = getMapChild(tree, 'on');
  assert.equal(onNode?.kind, 'seq');
  assert.equal(onNode?.seq?.length, 2);
  const jobs = getMapChild(tree, 'jobs');
  const testJob = getMapChild(jobs, 'test');
  const steps = getMapChild(testJob, 'steps');
  assert.equal(steps?.seq?.length, 2);
  const runText = getStringValue(getMapChild(steps?.seq?.[1], 'run'));
  assert.match(runText ?? '', /npm test/);
});

test('auditCiWorkflowFile detects pull_request_target PR head checkout, script injection, write-all, and broad artifact upload', () => {
  const leakyWorkflow = `
name: Unsafe PR Workflow
on:
  pull_request_target:
permissions: write-all
jobs:
  e2e:
    runs-on: ubuntu-latest
    env:
      DEPLOY_SECRET: \${{ secrets.DEPLOY_SECRET }}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "Title: \${{ github.event.pull_request.title }}"
      - run: printenv > env-dump.txt
      - uses: actions/upload-artifact@v4
        with:
          name: debug
          path: .
`;
  const findings = auditCiWorkflowFile('.github/workflows/pr.yml', leakyWorkflow);
  assert.equal(findings.some((f) => f.ruleId === 'TF-CI-001'), true);
  assert.equal(findings.some((f) => f.ruleId === 'TF-CI-003'), true);
  assert.equal(findings.some((f) => f.ruleId === 'TF-EGRESS-004'), true);
  assert.equal(findings.filter((f) => f.ruleId === 'TF-CI-002').length >= 3, true);
});

test('auditCiWorkflowFile passes a least-privilege pull_request test workflow', () => {
  const safeWorkflow = `
name: Safe CI
on:
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: npm test
      - uses: actions/upload-artifact@v4
        with:
          name: junit
          path: reports/junit.xml
`;
  const findings = auditCiWorkflowFile('.github/workflows/ci.yml', safeWorkflow);
  assert.equal(findings.length, 0);
});

test('auditComposeFile detects privileged mode, host network, sensitive host mounts, and 0.0.0.0 binds', () => {
  const composeYml = `
services:
  db-test:
    image: postgres:16
    privileged: true
    network_mode: host
    volumes:
      - ~/.aws:/root/.aws:ro
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "0.0.0.0:5432:5432"
  safe-redis:
    image: redis:7
    ports:
      - "127.0.0.1:6379:6379"
`;
  const findings = auditComposeFile('docker-compose.test.yml', composeYml);
  assert.equal(findings.filter((f) => f.ruleId === 'TF-INFRA-001').length, 5);
});
