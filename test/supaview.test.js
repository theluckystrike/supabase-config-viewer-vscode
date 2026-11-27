'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseSupabaseConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildProjectSpecMarkdown,
  buildProjectSpecCsv,
} = require('../src/supaview');
const { SupabaseViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const riskySample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'supabase.toml'), 'utf8');
const cleanSample = fs.readFileSync(path.join(__dirname, '..', 'samples', 'clean.supabase.toml'), 'utf8');

test('parseSupabaseConfig parses ports, schemas, buckets, edge functions, oauth and security findings', () => {
  const p = parseSupabaseConfig(riskySample, 'supabase.toml');
  assert.equal(p.meta.projectId, 'acme-saas-prod');
  assert.equal(p.meta.pgVersion, 'PG 15');
  assert.equal(p.ports.length, 5);
  assert.equal(p.buckets.length, 1);
  assert.equal(p.buckets[0].isPublic, true);
  assert.equal(p.functions.length, 2);
  assert.equal(p.functions.find((f) => f.name === 'stripe-webhook').verifyJwt, false);
  assert.equal(p.oauthProviders.length, 1);

  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('anonymous-sign-ins-enabled'));
  assert.ok(rules.has('email-confirmations-disabled'));
  assert.ok(rules.has('public-storage-bucket'));
  assert.ok(rules.has('edge-function-unverified-jwt'));
  assert.ok(rules.has('plaintext-secret-value'));
  assert.ok(rules.has('weak-password-length'));
  assert.ok(rules.has('broad-exposed-schema'));
  assert.ok(rules.has('insecure-site-url'));
});

test('clean.supabase.toml produces zero static security findings', () => {
  const p = parseSupabaseConfig(cleanSample, 'clean.supabase.toml');
  assert.equal(p.findings.length, 0);
  assert.equal(p.stats.findingErrors, 0);
  assert.equal(p.stats.findingWarnings, 0);
  assert.equal(p.buckets[0].isPublic, false);
  assert.equal(p.functions[0].verifyJwt, true);
});

test('SupabaseViewModel filters by kind, findings and text', () => {
  const p = parseSupabaseConfig(riskySample, 'supabase.toml');
  const vm = new SupabaseViewModel(p, 'supabase.toml', riskySample.length);
  assert.equal(vm.totalCount(), p.rows.length);
  assert.ok(vm.setFilter({ kind: 'auth' }) >= 4);
  assert.ok(vm.setFilter({ kind: 'function' }) >= 2);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 5);
  assert.ok(vm.setFilter({ text: 'stripe-webhook' }) >= 1);
  const d = vm.detail(1);
  assert.ok(d && d.name && Array.isArray(d.attrs));
});

test('audit, diff and project spec Markdown/CSV builders produce valid output', () => {
  const left = parseSupabaseConfig(riskySample, 'supabase.toml');
  const right = parseSupabaseConfig(cleanSample, 'clean.supabase.toml');
  const audit = buildAuditMarkdown([{ fileName: 'supabase.toml', parsed: left }]);
  assert.ok(audit.includes('# Supabase Auth, RLS, Edge Function and Storage Security Audit'));
  assert.ok(audit.includes('edge-function-unverified-jwt'));

  const diff = buildDiffMarkdown('supabase.toml', left, 'clean.supabase.toml', right);
  assert.ok(diff.includes('Setting Changes'));
  assert.ok(diff.includes('stripe-webhook'));

  const md = buildProjectSpecMarkdown(left, 'supabase.toml');
  assert.ok(md.includes('## Ports'));
  assert.ok(md.includes('54321'));

  const csv = buildProjectSpecCsv(left);
  assert.ok(csv.startsWith('Category,Section,Name,Value,Line\n'));
  assert.ok(csv.includes('port,api,port,54321'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const c = csp('vscode-webview:', 'abc123');
  assert.ok(c.includes("default-src 'none'"));
  assert.ok(c.includes("script-src 'nonce-abc123'"));
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'v.js', styleUri: 'v.css', title: 'supabase.toml', nonce: 'abc123' });
  assert.ok(html.includes('nonce="abc123"'));
  assert.ok(html.includes('zovoSupaview.getPro'));
});
