'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseBaseImage,
  parseDockerfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
} = require('../src/dockerfile');
const { DockerfileViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parseBaseImage extracts repo, tag and digest', () => {
  assert.deepEqual(parseBaseImage('node:22-alpine'), { raw: 'node:22-alpine', repo: 'node', tag: '22-alpine', digest: '', isScratch: false });
  assert.equal(parseBaseImage('ghcr.io/org/app:1.2@sha256:abc').digest, 'sha256:abc');
  assert.equal(parseBaseImage('scratch').isScratch, true);
});

test('parses sample multi-stage Dockerfile with security and cache-invalidation findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Dockerfile'));
  const parsed = parseDockerfile(buf, 'Dockerfile');
  assert.equal(parsed.stats.stageCount, 2);
  assert.equal(parsed.stats.edgeCount, 1);
  assert.equal(parsed.edges[0].from, 'builder');
  assert.equal(parsed.edges[0].to, 'runtime');
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('copy-before-install'));
  assert.ok(rules.has('consecutive-run'));
  assert.ok(rules.has('unpinned-base'));
  assert.ok(rules.has('plaintext-secret'));
  assert.ok(rules.has('pipe-to-shell'));
  assert.ok(rules.has('user-root'));
  assert.ok(rules.has('missing-healthcheck'));
});

test('detects ADD remote URL and passes clean hardened Dockerfile', () => {
  const bad = parseDockerfile('FROM alpine:3.20\nADD https://example.com/a.tar.gz /tmp/\nUSER app\nHEALTHCHECK CMD true\n', 'bad.Dockerfile');
  assert.ok(bad.findings.some((f) => f.rule === 'add-remote-url'));

  const clean = parseDockerfile('FROM node:22.11-alpine AS runtime\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci\nCOPY src ./src\nUSER node\nHEALTHCHECK CMD wget -qO- http://localhost:3000/health || exit 1\nCMD ["node", "src/index.js"]\n', 'clean.Dockerfile');
  assert.equal(clean.findings.length, 0);
});

test('DockerfileViewModel filters by layers, errors and text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Dockerfile'));
  const parsed = parseDockerfile(buf, 'Dockerfile');
  const vm = new DockerfileViewModel(parsed, 'Dockerfile', buf.length);
  assert.equal(vm.totalCount(), parsed.stats.instructionCount);
  assert.equal(vm.setFilter({ text: '', status: 'layers' }), parsed.stats.layerCount);
  assert.ok(vm.setFilter({ text: '', status: 'error' }) >= 3);
  assert.equal(vm.setFilter({ text: 'npm ci', status: '' }), 1);
  const det = vm.detail(1);
  assert.equal(det.op, 'FROM');
  assert.equal(det.stage, 'builder');
});

test('Pro report builders output audit, diff, CSV and build report Markdown', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Dockerfile'));
  const left = parseDockerfile(buf, 'Dockerfile');
  const right = parseDockerfile('FROM node:22-alpine AS runtime\nWORKDIR /app\nUSER node\nHEALTHCHECK CMD true\nCMD ["node", "index.js"]\n', 'Dockerfile.hardened');
  const audit = buildAuditMarkdown([{ fileName: 'Dockerfile', parsed: left }]);
  assert.match(audit, /Dockerfile Security & Layer-Cache Audit/);
  assert.match(audit, /pipe-to-shell/);
  const diff = buildDiffMarkdown('Dockerfile', left, 'Dockerfile.hardened', right);
  assert.match(diff, /Dockerfile Comparison Report/);
  assert.match(diff, /RESOLVED/);
  const csv = buildInventoryCsv(left);
  assert.match(csv, /^index,line,stage,op,is_layer,status,args/);
  const rep = buildReportMarkdown(left, 'Dockerfile');
  assert.match(rep, /Multi-Stage Build Graph/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'Dockerfile', nonce: 'xyz789' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-xyz789'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'xyz789'), /unsafe-inline/);
});
