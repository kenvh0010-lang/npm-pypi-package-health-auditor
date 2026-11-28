import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { parsePackageSpec, computeHealthScore, runAuditor } from '../src/main.js';

test('parses ecosystem prefixes and computes health scores + OSV CVEs', async () => {
  assert.deepEqual(parsePackageSpec('npm:express'), { ecosystem: 'npm', name: 'express' });
  assert.deepEqual(parsePackageSpec('pypi:fastapi'), { ecosystem: 'PyPI', name: 'fastapi' });
  assert.deepEqual(parsePackageSpec('requests', 'PyPI'), { ecosystem: 'PyPI', name: 'requests' });

  const srv = http.createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/npm/good-pkg') {
      res.end(JSON.stringify({
        'dist-tags': { latest: '2.1.0' },
        time: { '2.1.0': '2026-11-01T00:00:00.000Z' },
        versions: { '2.1.0': { license: 'MIT', repository: { url: 'git+https://github.com/org/good-pkg.git' } } },
      }));
    } else if (req.url === '/downloads/good-pkg') {
      res.end(JSON.stringify({ downloads: 12345 }));
    } else if (req.url === '/pypi/risky-pkg') {
      res.end(JSON.stringify({
        info: { version: '0.9.0', license: 'MIT', classifiers: ['Development Status :: 7 - Inactive'], home_page: 'https://github.com/org/risky' },
        releases: { '0.9.0': [{ upload_time_iso_8601: '2022-01-01T00:00:00Z' }] },
      }));
    } else if (req.url === '/osv') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const q = JSON.parse(body || '{}');
        res.end(JSON.stringify({
          vulns: q.package?.name === 'risky-pkg' ? [{ id: 'GHSA-1234', summary: 'Prototype bug' }] : [],
        }));
      });
    } else {
      res.writeHead(404).end('{}');
    }
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  const mockFetchJson = async (url, opts) => {
    let target = '';
    if (url.includes('registry.npmjs.org')) target = `http://127.0.0.1:${port}/npm/good-pkg`;
    else if (url.includes('api.npmjs.org')) target = `http://127.0.0.1:${port}/downloads/good-pkg`;
    else if (url.includes('pypi.org')) target = `http://127.0.0.1:${port}/pypi/risky-pkg`;
    else target = `http://127.0.0.1:${port}/osv`;
    const r = await fetch(target, opts);
    return { ok: r.ok, status: r.status, data: await r.json() };
  };

  try {
    const r1 = await runAuditor(
      { packages: ['npm:good-pkg', 'pypi:risky-pkg'] },
      {
        fetchJson: mockFetchJson,
        nowMs: Date.parse('2026-11-28T00:00:00Z'),
        pushData: async () => ({ chargedCount: 0, eventChargeLimitReached: false }),
      }
    );
    assert.equal(r1.pushed.length, 2);
    assert.equal(r1.pushed[0].riskLevel, 'low');
    assert.equal(r1.pushed[0].healthScore, 100);
    assert.equal(r1.pushed[0].monthlyDownloads, 12345);
    assert.equal(r1.pushed[1].riskLevel, 'high');
    assert.equal(r1.pushed[1].vulnerabilityCount, 1);

    let c = 0;
    const r2 = await runAuditor(
      { packages: ['npm:good-pkg', 'pypi:risky-pkg'] },
      {
        fetchJson: mockFetchJson,
        nowMs: Date.parse('2026-11-28T00:00:00Z'),
        pushData: async () => (++c > 1 ? { chargedCount: 0, eventChargeLimitReached: true } : { chargedCount: 1, eventChargeLimitReached: false }),
      }
    );
    assert.equal(r2.pushed.length, 1);
    assert.equal(computeHealthScore({ vulnerabilityCount: 0, deprecated: false, daysSincePublish: 10, hasLicense: true, hasRepo: true }).healthScore, 100);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
