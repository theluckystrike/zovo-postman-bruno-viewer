'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  detectFormat,
  parseCollection,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
  buildCurlSnippets,
} = require('../src/collection');
const { CollectionViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Postman & Bruno Collection parser and model', () => {
  const samplePostman = fs.readFileSync(path.join(__dirname, '..', 'samples', 'payments.postman_collection.json'));
  const sampleBru = fs.readFileSync(path.join(__dirname, '..', 'samples', 'get-orders.bru'));

  it('parses Postman collection endpoints, auth matrix, variables and security findings', () => {
    const parsed = parseCollection(samplePostman, 'payments.postman_collection.json');
    assert.equal(parsed.meta.format, 'Postman Collection');
    assert.equal(parsed.stats.endpointCount, 2);
    assert.equal(parsed.stats.protectedCount, 1);
    assert.equal(parsed.stats.varCount, 2);
    assert.ok(parsed.findings.some((f) => f.rule === 'api-env-secret-exposed'));
    assert.ok(parsed.findings.some((f) => f.rule === 'api-hardcoded-secret'));
    assert.ok(parsed.findings.some((f) => f.rule === 'api-secret-in-query'));
    assert.ok(parsed.findings.some((f) => f.rule === 'api-insecure-http'));
    assert.ok(parsed.findings.some((f) => f.rule === 'api-unauth-mutation'));
    assert.ok(parsed.findings.some((f) => f.rule === 'api-unsafe-script'));
  });

  it('parses Bruno .bru request cleanly when using {{variable}} auth', () => {
    const parsed = parseCollection(sampleBru, 'get-orders.bru');
    assert.equal(parsed.meta.format, 'Bruno Request (.bru)');
    assert.equal(parsed.stats.endpointCount, 1);
    assert.equal(parsed.stats.protectedCount, 1);
    assert.equal(parsed.stats.findingErrors, 0);
  });

  it('parses Postman environment and bruno.json manifest', () => {
    const envJson = JSON.stringify({
      name: 'Prod Env',
      _postman_variable_scope: 'environment',
      values: [
        { key: 'apiUrl', value: 'https://api.example.com', enabled: true },
        { key: 'stripeSecretKey', value: 'sk-live1234567890abcdefghij', type: 'secret', enabled: true },
      ],
    });
    const parsedEnv = parseCollection(envJson, 'prod.postman_environment.json');
    assert.equal(parsedEnv.meta.format, 'Postman Environment');
    assert.ok(parsedEnv.findings.some((f) => f.rule === 'api-env-secret-exposed'));

    const brunoJson = JSON.stringify({ version: '1', name: 'Billing Bruno', type: 'collection', ignore: ['node_modules'] });
    const parsedBruno = parseCollection(brunoJson, 'bruno.json');
    assert.equal(parsedBruno.meta.format, 'Bruno Manifest (bruno.json)');
    assert.equal(parsedBruno.stats.rowCount, 1);
  });

  it('supports CollectionViewModel filtering, pagination and detail', () => {
    const parsed = parseCollection(samplePostman, 'payments.postman_collection.json');
    const vm = new CollectionViewModel(parsed, 'payments.postman_collection.json', samplePostman.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 2);
    const rows = vm.rows(0, 10);
    assert.equal(rows.length, fCount);
    const det = vm.detail(rows[0].index);
    assert.ok(det && det.attrs.length > 0);
  });

  it('builds Markdown audit, diff, CSV, Markdown inventory and redacted cURL snippets', () => {
    const p1 = parseCollection(samplePostman, 'payments.postman_collection.json');
    const p2 = parseCollection(sampleBru, 'get-orders.bru');
    const audit = buildAuditMarkdown([{ fileName: 'payments.postman_collection.json', parsed: p1 }]);
    assert.match(audit, /API Collection Security & Auth Audit/);
    const diff = buildDiffMarkdown('payments.postman_collection.json', p1, 'get-orders.bru', p2);
    assert.match(diff, /API Collection Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /^line,kind,name,folder,method_or_scope,url_or_value,risk/m);
    const inv = buildInventoryMarkdown(p1, 'payments.postman_collection.json');
    assert.match(inv, /API Collection Inventory/);
    const curl = buildCurlSnippets(p1);
    assert.match(curl, /\[REDACTED SECRET\]/);
    assert.doesNotMatch(curl, /sk-prod99998888777766665555/);
  });

  it('generates strict CSP HTML and detects formats', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'payments.postman_collection.json' });
    assert.match(html, /default-src 'none'/);
    assert.match(csp('vscode-webview://x', 'abc'), /script-src 'nonce-abc'/);
    assert.equal(detectFormat('insomnia-v4.json', ''), 'Insomnia Export');
  });
});
