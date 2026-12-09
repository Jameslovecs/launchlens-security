import test from 'node:test';
import assert from 'node:assert/strict';
import { runScan } from '../lib/scanner/index.mjs';
import { annotateCoverage, reportHeadline, summarizeCoverage } from '../lib/scanner/coverage.mjs';

const json = (value, status = 200) => new Response(JSON.stringify(value), { status });
const sha = 'a'.repeat(40);
const cleanOSV = async (_url, init) => json({ results: JSON.parse(init.body).queries.map(() => ({})) });
const lockfile = count => JSON.stringify({ packages: Object.fromEntries(Array.from({ length: count }, (_, i) => [`node_modules/package-${i}`, { version: '1.0.0' }])) });

test('the saved report from the reported incident is partial despite two passed checks', () => {
  const legacy = {
    findings: [], warnings: [],
    coverage: { discoveryMode: 'common-path fallback', filesInspected: 3, packagesChecked: 200, packagesDiscovered: 703 },
    checks: [
      { name: 'Source pattern checks', status: 'passed', detail: '3 files read.' },
      { name: 'Known dependency vulnerabilities', status: 'passed', detail: 'No matches.' },
    ],
  };
  const result = annotateCoverage(legacy);
  assert.equal(result.coverage.status, 'partial');
  assert.ok(result.checks.every(c => c.status === 'partial'));
  assert.match(reportHeadline(result), /^Partial scan/);
  assert.ok(result.coverage.reasons.some(reason => reason.includes('200 of 703')));
  assert.deepEqual(annotateCoverage(result), result);
  assert.equal(legacy.checks[0].status, 'passed', 'classification must not mutate saved input');
});

test('703 clean versions still produce a partial result when only 200 are queried', async () => {
  const result = await runScan({ kind: 'lockfile', filename: 'package-lock.json', content: lockfile(703) }, cleanOSV);
  assert.equal(result.findings.length, 0);
  assert.equal(result.coverage.packagesChecked, 200);
  assert.equal(result.coverage.packagesDiscovered, 703);
  assert.equal(result.coverage.status, 'partial');
  assert.equal(result.checks[0].status, 'partial');
  assert.ok(result.coverage.reasons.some(reason => reason.includes('503 were not checked')));
  assert.match(reportHeadline(result), /^Partial scan/);
});

test('a complete supported dependency lookup remains a bounded result', async () => {
  const result = await runScan({ kind: 'lockfile', filename: 'requirements.txt', content: 'requests==2.32.5' }, cleanOSV);
  assert.equal(result.coverage.status, 'bounded');
  assert.equal(result.checks[0].status, 'passed');
  assert.deepEqual(result.coverage.reasons, []);
  assert.equal(reportHeadline(result), 'No findings in completed checks');
});

test('unsupported dependency entries cannot disappear behind a green result', async () => {
  const result = await runScan({ kind: 'lockfile', filename: 'requirements.txt', content: 'requests==2.32.5\nflask>=3' }, cleanOSV);
  assert.equal(result.coverage.status, 'partial');
  assert.equal(result.checks[0].status, 'partial');
  assert.match(result.coverage.reasons[0], /unsupported dependency entries/);
});

test('common-path fallback with no findings reports its discovery failure and actual source count', async () => {
  const result = await runScan({ kind: 'repository', target: 'owner/repo' }, async (url, init) => {
    if (String(url).includes('api.github.com')) return json({}, 403);
    if (String(url).includes('querybatch')) return cleanOSV(url, init);
    if (String(url).endsWith('/package-lock.json')) return new Response(lockfile(1));
    if (String(url).endsWith('/next.config.ts')) return new Response('export default {};');
    return new Response(null, { status: 404 });
  });
  assert.equal(result.findings.length, 0);
  assert.equal(result.coverage.status, 'partial');
  assert.equal(result.coverage.sourceFilesInspected, 1);
  assert.equal(result.coverage.filesInspected, 2);
  assert.match(result.coverage.discoveryFailure, /HTTP 403/);
  assert.equal(result.checks[0].status, 'partial');
  assert.equal(result.checks[1].status, 'passed', 'a fully queried dependency file retains its own bounded result');
});

for (const mode of ['file cap', 'unreadable file', 'truncated tree']) {
  test(`repository ${mode} cannot produce a passed source check`, async () => {
    const files = Array.from({ length: mode === 'file cap' ? 20 : 2 }, (_, i) => ({ type: 'blob', mode: '100644', path: `server${i}.js`, sha, size: 10 }));
    const result = await runScan({ kind: 'repository', target: 'owner/repo' }, async url => {
      if (String(url).includes('/commits?')) return json([{ sha, commit: { tree: { sha } } }]);
      if (String(url).includes('/git/trees/')) return json({ sha, truncated: mode === 'truncated tree', tree: files });
      if (mode === 'unreadable file' && String(url).endsWith('/server1.js')) return new Response(null, { status: 503 });
      return new Response('const n = 1;');
    });
    assert.equal(result.findings.length, 0);
    assert.equal(result.coverage.status, 'partial');
    assert.equal(result.checks[0].status, 'partial');
  });
}

test('upstream failure has no dependency verdict', async () => {
  const result = await runScan({ kind: 'lockfile', filename: 'requirements.txt', content: 'requests==2.32.5' }, async () => json({}, 503));
  assert.equal(result.coverage.status, 'partial');
  assert.equal(result.coverage.packagesChecked, 0);
  assert.equal(result.checks[0].status, 'skipped');
  assert.match(reportHeadline(result), /^Partial scan/);
});

test('incomplete advisory metadata keeps findings while labelling the report partial', async () => {
  const result = await runScan({ kind: 'lockfile', filename: 'requirements.txt', content: 'requests==2.19.0' }, async url => {
    if (String(url).endsWith('/querybatch')) return json({ results: [{ vulns: [{ id: 'example' }] }] });
    return json({}, 503);
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.checks[0].status, 'attention');
  assert.equal(result.checks[0].coverage, 'partial');
  assert.equal(reportHeadline(result), '1 finding · partial scan');
  assert.ok(summarizeCoverage(result).partial);
});
