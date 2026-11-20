import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, describe, it } from 'node:test';
import { scan, scanSecurity, scanSeo, scanSpeed, ScanError, VERSION, type FetchLike } from '../src/index.ts';
import { decodeEntities, readTags, visibleText } from '../src/html.ts';
import { isOwnZone, isPrivateHost, resolveScanTarget } from '../src/fetch.ts';
import { computeScore, finalizeScan } from '../src/results.ts';
import { goodPage, secureSite, weakSite } from './fixtures.ts';
import type { Fixture } from './server.ts';
import type { Finding, Pass } from '../src/index.ts';

const opts = { allowPrivateHosts: true };

describe('scan', () => {
  let weak: Fixture;
  let secure: Fixture;
  before(async () => {
    [weak, secure] = await Promise.all([weakSite(), secureSite()]);
  });
  after(async () => {
    await Promise.all([weak.close(), secure.close()]);
  });

  it('runs all three scans by default and returns plain JSON', async () => {
    const report = await scan(secure.url, opts);
    assert.deepEqual(Object.keys(report.results).sort(), ['security', 'seo', 'speed']);
    assert.deepEqual(report.errors, {});
    assert.equal(report.url, secure.url);
    assert.deepEqual(JSON.parse(JSON.stringify(report)), report);
    assert.equal(report.results.security?.scan_type, 'security');
    assert.equal(report.results.seo?.scan_type, 'seo');
    assert.equal(report.results.speed?.scan_type, 'speed');
  });

  it('runs only the scans in `checks`', async () => {
    const report = await scan(weak.url, { ...opts, checks: ['seo'] });
    assert.deepEqual(Object.keys(report.results), ['seo']);
    assert.ok(report.results.seo);
  });

  it('records a failing scan in `errors` and still returns the others', async () => {
    const site = await secureSite();
    const flaky: FetchLike = (input, init) => {
      if (init?.headers && 'Accept-Encoding' in (init.headers as Record<string, string>)) {
        return Promise.reject(new Error('connection reset'));
      }
      return fetch(input, init);
    };
    try {
      const report = await scan(site.url, { ...opts, fetch: flaky });
      assert.ok(report.results.security);
      assert.ok(report.results.seo);
      assert.equal(report.results.speed, undefined);
      assert.match(report.errors.speed ?? '', /connection reset/);
    } finally {
      await site.close();
    }
  });

  it('throws before sending anything for an invalid or private URL', async () => {
    const calls: string[] = [];
    const spy: FetchLike = (input) => {
      calls.push(input);
      return Promise.reject(new Error('should not be called'));
    };
    await assert.rejects(scan('', { fetch: spy }), { code: 'invalid-url' });
    await assert.rejects(scan('http://', { fetch: spy }), { code: 'invalid-url' });
    for (const target of [
      'http://localhost:3000',
      'http://127.0.0.1',
      'http://10.1.2.3',
      'http://192.168.0.5',
      'http://[::1]/',
    ]) {
      await assert.rejects(scanSecurity(target, { fetch: spy }), { name: 'ScanError', code: 'private-host' });
    }
    assert.deepEqual(calls, []);
  });

  it('uses an injected fetch and never touches the network', async () => {
    const seen: string[] = [];
    const fake: FetchLike = (input, init) => {
      seen.push(`${init?.method ?? 'GET'} ${input}`);
      const path = new URL(input).pathname;
      if (path === '/') {
        return Promise.resolve(new Response(goodPage, { headers: { 'content-type': 'text/html; charset=utf-8' } }));
      }
      return Promise.resolve(new Response('not found', { status: 404 }));
    };
    const seo = await scanSeo('example.com/', { fetch: fake });
    assert.equal(seo.target, 'https://example.com');
    assert.ok(seo.passed.some((p) => p.id === 'pass-title'));
    assert.ok(seen.includes('GET https://example.com/'));
    assert.ok(seen.every((line) => line.includes('https://example.com')));

    const speed = await scanSpeed('https://example.com', { fetch: fake });
    assert.equal(speed.scan_type, 'speed');
  });

  it('skips the checks a same-zone request cannot see when ownHost matches', async () => {
    const requested: string[] = [];
    const fake: FetchLike = (input) => {
      requested.push(input);
      return Promise.resolve(
        new Response('<html><title>x</title></html>', { headers: { 'content-type': 'text/html' } }),
      );
    };
    const normal = await scanSecurity('https://shop.example.com', { fetch: fake });
    assert.ok(normal.findings.some((f) => f.id === 'missing-hsts'));
    assert.ok(requested.includes('http://shop.example.com'));

    requested.length = 0;
    const own = await scanSecurity('https://shop.example.com', { fetch: fake, ownHost: 'www.example.com' });
    assert.ok(!own.findings.some((f) => f.id === 'missing-hsts'));
    assert.ok(!requested.includes('http://shop.example.com'));
  });

  it('exposes a ScanError with a code, and VERSION matches package.json', () => {
    const error = new ScanError('boom', 'unreachable');
    assert.ok(error instanceof Error);
    assert.equal(error.code, 'unreachable');
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    assert.equal(VERSION, pkg.version);
  });
});

describe('scoring', () => {
  const finding = (severity: Finding['severity'], id: string = severity): Finding => ({
    id,
    category: 'c',
    title: 't',
    severity,
    evidence: 'e',
    remediation: 'r',
    owasp: null,
  });
  const pass = (id: string): Pass => ({
    id,
    category: 'c',
    title: id,
    description: 'd',
    severity: 'pass',
    evidence: 'e',
    remediation: 'r',
    owasp: null,
  });

  it('is the share of scored checks that passed, and info findings do not count', () => {
    assert.equal(computeScore([], []), 100);
    assert.equal(computeScore([finding('low')], [pass('a'), pass('b'), pass('c')]), 75);
    assert.equal(computeScore([finding('info'), finding('info', 'i2')], [pass('a')]), 100);
  });

  it('takes a capped extra penalty for critical and high findings', () => {
    const passes = Array.from({ length: 96 }, (_, i) => pass(`p${i}`));
    // 96 of 97 checks passed is 99, minus 2 for one high finding.
    assert.equal(computeScore([finding('high')], passes), 97);
    // 96 of 101 is 95; four critical and one high would cost 18, but the penalty stops at 12.
    const many = [
      finding('critical', 'c1'),
      finding('critical', 'c2'),
      finding('critical', 'c3'),
      finding('critical', 'c4'),
      finding('high'),
    ];
    assert.equal(computeScore(many, passes), 83);
  });

  it('sorts findings by severity, drops duplicate ids and grades the score', () => {
    const result = finalizeScan(
      [finding('low', 'a'), finding('critical', 'b'), finding('low', 'a'), finding('medium', 'c')],
      [pass('p')],
      'security',
      { target: 'https://example.com' },
    );
    assert.deepEqual(
      result.findings.map((f) => f.id),
      ['b', 'c', 'a'],
    );
    assert.equal(result.summary.failed, 3);
    assert.equal(result.summary.total, 4);
    assert.equal(result.summary.critical, 1);
    assert.equal(result.grade, 'F');
  });
});

describe('helpers', () => {
  it('reads tags like a browser: quoted ">", comments and script text are not markup', () => {
    const doc = `<!-- <img src="no.png"> --><IMG alt="a > b" src=x.png><script>var s = "<img src='no2.png'>";</script><meta charset=utf-8>`;
    const tags = readTags(doc, new Set(['img', 'meta', 'script']));
    assert.deepEqual(
      tags.map((t) => t.name),
      ['img', 'script', 'meta'],
    );
    assert.equal(tags[0]?.attrs.alt, 'a > b');
    assert.equal(tags[0]?.attrs.src, 'x.png');
    assert.equal(tags[2]?.attrs.charset, 'utf-8');
  });

  it('extracts visible text and decodes entities', () => {
    assert.equal(
      visibleText('<p>Fish &amp; chips</p><script>hidden()</script><style>p{}</style><!-- no -->'),
      'Fish & chips',
    );
    assert.equal(decodeEntities('&copy; &#169; &#xA9; &unknown;'), '© © © &unknown;');
  });

  it('recognises private and public hosts', () => {
    for (const host of [
      'localhost',
      'app.localhost',
      '127.0.0.1',
      '127.8.8.8',
      '0.0.0.0',
      '10.0.0.1',
      '172.16.0.1',
      '172.31.255.1',
      '192.168.1.1',
      '169.254.1.1',
      '[::1]',
      '[fd00::1]',
      '[fe80::1]',
    ]) {
      assert.equal(isPrivateHost(host), true, host);
    }
    for (const host of ['example.com', '8.8.8.8', '172.32.0.1', '172.15.0.1', '[2001:db8::1]']) {
      assert.equal(isPrivateHost(host), false, host);
    }
  });

  it('adds https to a bare domain and keeps the rest', () => {
    assert.equal(resolveScanTarget('example.com/pricing?a=1').href, 'https://example.com/pricing?a=1');
    assert.equal(resolveScanTarget('  http://example.com  ').protocol, 'http:');
    assert.equal(resolveScanTarget('http://127.0.0.1:8080', { allowPrivateHosts: true }).port, '8080');
  });

  it('matches an own host and its subdomains, with or without www', () => {
    assert.equal(isOwnZone('example.com', 'www.example.com'), true);
    assert.equal(isOwnZone('api.example.com', 'example.com'), true);
    assert.equal(isOwnZone('notexample.com', 'example.com'), false);
    assert.equal(isOwnZone('example.com', undefined), false);
  });
});
