import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { scanSecurity } from '../src/index.ts';
import { catchAllSite, secureSite, weakSite } from './fixtures.ts';
import type { Fixture } from './server.ts';

const ids = (result: { findings: { id: string }[] }) => result.findings.map((f) => f.id);

describe('scanSecurity', () => {
  let weak: Fixture;
  let secure: Fixture;
  let catchAll: Fixture;

  before(async () => {
    [weak, secure, catchAll] = await Promise.all([weakSite(), secureSite(), catchAllSite()]);
  });
  after(async () => {
    await Promise.all([weak.close(), secure.close(), catchAll.close()]);
  });

  it('reports missing and weak headers, cookie flags and version leaks', async () => {
    const result = await scanSecurity(weak.url, { allowPrivateHosts: true });
    const found = ids(result);

    for (const id of [
      'weak-csp',
      'missing-xfo',
      'missing-hsts',
      'missing-xcto',
      'missing-referrer-policy',
      'server-version-disclosure',
      'x-powered-by-disclosure',
      'cookie-no-httponly',
      'cookie-no-secure',
      'cookie-no-samesite',
      'missing-security-txt',
    ]) {
      assert.ok(found.includes(id), `expected ${id} in ${found.join(', ')}`);
    }
    assert.equal(result.scan_type, 'security');
    assert.equal(result.target, weak.url);
    assert.ok(result.score < 50, `score ${result.score}`);
    assert.equal(result.grade, 'F');
    assert.ok(result.findings.every((f) => f.remediation && f.evidence && f.severity !== undefined));
  });

  it('reads the page source: secrets, inline handlers, noopener, CSRF, SRI, generator', async () => {
    const found = ids(await scanSecurity(weak.url, { allowPrivateHosts: true }));
    for (const id of [
      'source-leak-aws-access-key-id',
      'inline-event-handlers',
      'blank-without-noopener',
      'missing-csrf-token',
      'missing-sri',
      'generator-meta-tag',
      'wordpress-detected',
    ]) {
      assert.ok(found.includes(id), `expected ${id} in ${found.join(', ')}`);
    }
  });

  it('runs the active probes by default and finds what they were built to find', async () => {
    const result = await scanSecurity(weak.url, { allowPrivateHosts: true });
    const found = ids(result);
    for (const id of [
      'cors-origin-reflection',
      'trace-enabled',
      'dangerous-methods',
      'exposed---env',
      'admin-exposed--admin',
      'open-redirect',
      'error-stack-trace',
      'error-path-disclosure',
    ]) {
      assert.ok(found.includes(id), `expected ${id} in ${found.join(', ')}`);
    }
    const cors = result.findings.find((f) => f.id === 'cors-origin-reflection');
    assert.equal(cors?.severity, 'high');
    assert.equal(result.findings.find((f) => f.id === 'exposed---env')?.severity, 'critical');
    // The file's contents are never put in a result.
    assert.ok(!JSON.stringify(result).includes('hunter' + '2'));
  });

  it('passes a hardened site with a high score and no header findings', async () => {
    const result = await scanSecurity(secure.url, { allowPrivateHosts: true });
    const found = ids(result);
    assert.deepEqual(
      found.filter((id) => id.startsWith('missing-') && id !== 'missing-sri'),
      [],
    );
    assert.ok(!found.includes('weak-csp'));
    assert.ok(result.score >= 90, `score ${result.score}`);
    assert.equal(result.grade, 'A');
    const passedIds = result.passed.map((p) => p.id);
    for (const id of ['pass-csp', 'pass-hsts', 'pass-clickjacking', 'pass-cors', 'pass-trace', 'pass-security-txt']) {
      assert.ok(passedIds.includes(id), `expected ${id} to pass`);
    }
    assert.ok(result.passed.every((p) => p.description && p.evidence && p.remediation));
  });

  it('does not take a catch-all page for a leaked file or an admin panel', async () => {
    const found = ids(await scanSecurity(catchAll.url, { allowPrivateHosts: true }));
    assert.deepEqual(
      found.filter((id) => id.startsWith('exposed-') || id.startsWith('admin-exposed-')),
      [],
    );
  });

  it('with active: false sends only ordinary GET requests and does not claim the skipped checks passed', async () => {
    const site = await weakSite();
    try {
      const result = await scanSecurity(site.url, { allowPrivateHosts: true, active: false });
      const found = ids(result);

      assert.ok(site.hits.length > 0);
      assert.ok(
        site.hits.every((hit) => hit.method === 'GET'),
        'only GET requests',
      );
      assert.ok(
        site.hits.every((hit) => !hit.headers.origin),
        'no forged Origin header',
      );
      assert.ok(
        site.hits.every((hit) => !hit.path.includes('?')),
        'no query probes',
      );
      const guessed = ['/.env', '/.git/HEAD', '/admin', '/phpmyadmin', '/wp-login.php', '/config.php'];
      assert.ok(
        site.hits.every((hit) => !guessed.includes(hit.path)),
        'no guessed paths',
      );

      for (const id of [
        'cors-origin-reflection',
        'trace-enabled',
        'dangerous-methods',
        'exposed---env',
        'open-redirect',
      ]) {
        assert.ok(!found.includes(id), `${id} needs a probe`);
      }
      const passedIds = result.passed.map((p) => p.id);
      for (const id of [
        'pass-cors',
        'pass-trace',
        'pass-methods',
        'pass-sensitive-files',
        'pass-admin-paths',
        'pass-open-redirect',
      ]) {
        assert.ok(!passedIds.includes(id), `${id} must not pass without its probe`);
      }
      // Checks that only read ordinary responses still run.
      assert.ok(found.includes('missing-xfo'));
      assert.ok(found.includes('error-stack-trace'));
    } finally {
      await site.close();
    }
  });

  it('sends siteprobe/<version> as the User-Agent unless told otherwise', async () => {
    const site = await secureSite();
    try {
      await scanSecurity(site.url, { allowPrivateHosts: true });
      assert.ok(site.hits.every((hit) => /^siteprobe\/\d+\.\d+\.\d+$/.test(String(hit.headers['user-agent']))));
      site.hits.length = 0;
      await scanSecurity(site.url, { allowPrivateHosts: true, userAgent: 'my-bot/9' });
      assert.ok(site.hits.length > 0 && site.hits.every((hit) => hit.headers['user-agent'] === 'my-bot/9'));
    } finally {
      await site.close();
    }
  });

  it('throws a ScanError when the site cannot be reached', async () => {
    const site = await secureSite();
    await site.close();
    await assert.rejects(scanSecurity(site.url, { allowPrivateHosts: true }), { code: 'unreachable' });
  });
});
