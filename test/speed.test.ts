import assert from 'node:assert/strict';
import { after, describe, it } from 'node:test';
import { scanSpeed } from '../src/index.ts';
import { goodPage } from './fixtures.ts';
import { html, serve, type Fixture } from './server.ts';

const ids = (result: { findings: { id: string }[] }) => result.findings.map((f) => f.id);
const opts = { allowPrivateHosts: true };

describe('scanSpeed', () => {
  const sites: Fixture[] = [];
  const start = async (...args: Parameters<typeof serve>) => {
    const site = await serve(...args);
    sites.push(site);
    return site;
  };
  after(async () => {
    await Promise.all(sites.map((site) => site.close()));
  });

  it('measures a slow first byte', async () => {
    const site = await start({ '/': { ...html(), delayMs: 900, body: goodPage } });
    const result = await scanSpeed(site.url, opts);
    assert.ok(ids(result).includes('slow-ttfb'), ids(result).join(', '));
    assert.ok(result.metrics.ttfb_ms >= 800, `ttfb ${result.metrics.ttfb_ms}`);
    assert.equal(result.findings.find((f) => f.id === 'slow-ttfb')?.severity, 'medium');
    assert.equal(result.scan_type, 'speed');
  });

  it('flags large HTML, heavy inline code, many scripts and blocking scripts', async () => {
    const scripts = Array.from({ length: 14 }, (_, i) => `<script src="/s${i}.js"></script>`).join('');
    const body = `<html lang="en"><head><meta charset="utf-8"><title>Heavy</title>${scripts}</head><body><script>${'a'.repeat(90 * 1024)}</script><!-- ${'c'.repeat(230 * 1024)} --></body></html>`;
    const site = await start({ '/': { ...html(), body } });
    const result = await scanSpeed(site.url, opts);
    const found = ids(result);
    for (const id of ['large-html', 'large-inline-js', 'many-scripts', 'render-blocking-scripts']) {
      assert.ok(found.includes(id), `expected ${id} in ${found.join(', ')}`);
    }
    assert.equal(result.findings.find((f) => f.id === 'render-blocking-scripts')?.severity, 'high');
    assert.ok(result.metrics.html_bytes > 300 * 1024);
    assert.equal(result.metrics.script_count, 14);
  });

  it('does not count defer, async, module or JSON-LD scripts as render-blocking', async () => {
    const body = `<html lang="en"><head><meta charset="utf-8"><title>Fine</title>
<script src="/a.js" defer></script><script src="/b.js" async></script><script type="module" src="/c.js"></script>
<script type="application/ld+json">{}</script></head><body>ok</body></html>`;
    const site = await start({ '/': { ...html(), body } });
    assert.ok(!ids(await scanSpeed(site.url, opts)).includes('render-blocking-scripts'));
  });

  it('judges compression: gzip passes, plain HTML is flagged, and active: false makes no judgement', async () => {
    const gzipped = await start({ '/': { ...html({ 'cache-control': 'max-age=60' }), body: goodPage, gzip: true } });
    const plain = await start({ '/': { ...html({ 'cache-control': 'max-age=60' }), body: goodPage } });

    const ok = await scanSpeed(gzipped.url, opts);
    assert.ok(!ids(ok).includes('no-compression'));
    assert.ok(ok.passed.some((p) => p.id === 'pass-compression'));

    const bad = await scanSpeed(plain.url, opts);
    assert.ok(ids(bad).includes('no-compression'));
    assert.ok(plain.hits.some((hit) => hit.path === '/cdn-cgi/trace'));

    plain.hits.length = 0;
    const quiet = await scanSpeed(plain.url, { ...opts, active: false });
    assert.ok(!ids(quiet).includes('no-compression'));
    assert.ok(plain.hits.every((hit) => hit.path !== '/cdn-cgi/trace'));
  });

  it('counts redirects and reports the chain', async () => {
    const site = await start({
      '/': { status: 301, headers: { location: '/a' } },
      '/a': { status: 301, headers: { location: '/b' } },
      '/b': { ...html({ 'cache-control': 'max-age=60' }), body: goodPage },
    });
    const result = await scanSpeed(site.url, opts);
    assert.equal(result.metrics.redirect_count, 2);
    assert.ok(ids(result).includes('redirect-chain'));

    const long = await start({
      '/': { status: 301, headers: { location: '/1' } },
      '/1': { status: 301, headers: { location: '/2' } },
      '/2': { status: 301, headers: { location: '/3' } },
      '/3': { ...html(), body: goodPage },
    });
    const many = await scanSpeed(long.url, opts);
    assert.ok(ids(many).includes('many-redirects'));
    assert.equal(many.findings.find((f) => f.id === 'many-redirects')?.severity, 'medium');
  });

  it('downloads a sample of CSS and JS and flags oversized or slow ones, within maxAssetProbes', async () => {
    const body = `<html lang="en"><head><meta charset="utf-8"><title>Assets</title>
<link rel="stylesheet" href="/slow.css"><script defer src="/big.js"></script><script defer src="/a.js"></script><script defer src="/b.js"></script>
</head><body>ok</body></html>`;
    const site = await start({
      '/': { ...html(), body },
      '/big.js': { body: 'x'.repeat(600 * 1024) },
      '/slow.css': { delayMs: 1700, body: 'a{}' },
      '/a.js': { body: 'a' },
      '/b.js': { body: 'b' },
    });
    const result = await scanSpeed(site.url, opts);
    const found = ids(result);
    assert.ok(found.includes('large-resource'), found.join(', '));
    assert.ok(found.some((id) => id.startsWith('slow-resource-')));
    assert.equal(result.metrics.resources_probed, 4);

    site.hits.length = 0;
    const limited = await scanSpeed(site.url, { ...opts, maxAssetProbes: 2 });
    assert.equal(limited.metrics.resources_probed, 2);
  });

  it('gives up on a request that outlasts timeoutMs', async () => {
    const site = await start({ '/': { ...html(), delayMs: 1500, body: goodPage } });
    await assert.rejects(scanSpeed(site.url, { ...opts, timeoutMs: 150 }), { name: 'ScanError', code: 'unreachable' });
  });
});
