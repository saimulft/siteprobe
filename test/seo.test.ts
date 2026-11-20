import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { scanSeo } from '../src/index.ts';
import { badPage, goodPage, secureSite } from './fixtures.ts';
import { html, serve, type Fixture } from './server.ts';

const ids = (result: { findings: { id: string }[] }) => result.findings.map((f) => f.id);
const opts = { allowPrivateHosts: true };

describe('scanSeo', () => {
  let bad: Fixture;
  let good: Fixture;

  before(async () => {
    bad = await serve({
      '/': { ...html(), body: badPage },
      '/gone': { status: 404, body: 'gone' },
      '/robots.txt': { headers: { 'content-type': 'text/plain' }, body: 'User-agent: *\nDisallow: /\n' },
    });
    good = await secureSite();
  });
  after(async () => {
    await Promise.all([bad.close(), good.close()]);
  });

  it('finds the common on-page problems', async () => {
    const result = await scanSeo(bad.url, opts);
    const found = ids(result);
    for (const id of [
      'short-title',
      'missing-meta-description',
      'multiple-h1',
      'noindex',
      'images-missing-alt',
      'missing-viewport',
      'missing-html-lang',
      'missing-canonical',
      'incomplete-open-graph',
      'thin-content',
      'no-structured-data',
      'robots-disallow-all',
      'broken-internal-links',
    ]) {
      assert.ok(found.includes(id), `expected ${id} in ${found.join(', ')}`);
    }
    assert.equal(result.findings.find((f) => f.id === 'noindex')?.severity, 'critical');
    assert.equal(result.scan_type, 'seo');
    assert.ok(result.score < 40, `score ${result.score}`);
    assert.equal(result.metrics.h1_count, 2);
    assert.equal(result.metrics.image_count, 2);
    assert.equal(result.metrics.has_json_ld, false);
    assert.ok(result.metrics.word_count < 20);
  });

  it('passes a page with the basics in place', async () => {
    const result = await scanSeo(good.url, opts);
    const found = ids(result);
    for (const id of [
      'missing-title',
      'short-title',
      'long-title',
      'missing-meta-description',
      'missing-h1',
      'noindex',
      'missing-viewport',
      'missing-html-lang',
      'missing-canonical',
      'incomplete-open-graph',
      'no-structured-data',
      'no-robots-txt',
      'no-sitemap',
      'robots-disallow-all',
    ]) {
      assert.ok(!found.includes(id), `did not expect ${id}`);
    }
    const passedIds = result.passed.map((p) => p.id);
    for (const id of [
      'pass-title',
      'pass-meta-desc',
      'pass-h1',
      'pass-canonical',
      'pass-schema',
      'pass-sitemap',
      'pass-indexable',
    ]) {
      assert.ok(passedIds.includes(id), `expected ${id} to pass`);
    }
    assert.equal(result.metrics.has_canonical, true);
    assert.equal(result.metrics.has_json_ld, true);
    assert.equal(result.metrics.h1_count, 1);
  });

  it('flags a canonical URL that points elsewhere, and a noindex sent as a header', async () => {
    const site = await serve({
      '/': {
        ...html({ 'x-robots-tag': 'noindex' }),
        body: goodPage.replace(
          '<link rel="canonical" href="/">',
          '<link rel="canonical" href="https://elsewhere.example.com/page">',
        ),
      },
    });
    try {
      const found = await scanSeo(site.url, opts);
      assert.ok(ids(found).includes('canonical-mismatch'));
      const noindex = found.findings.find((f) => f.id === 'noindex');
      assert.match(noindex?.evidence ?? '', /X-Robots-Tag header/);
    } finally {
      await site.close();
    }
  });

  it('checks only as many internal links as maxLinks allows', async () => {
    const links = ['/ok-1', '/ok-2', '/gone-1', '/gone-2'].map((href) => `<a href="${href}">x</a>`).join('');
    const site = await serve({
      '/': { ...html(), body: goodPage.replace('</main>', `${links}</main>`) },
      '/ok-1': { body: 'ok' },
      '/ok-2': { body: 'ok' },
      '/gone-1': { status: 404, body: 'gone' },
      '/gone-2': { status: 404, body: 'gone' },
    });
    try {
      assert.ok(ids(await scanSeo(site.url, { ...opts, maxLinks: 2 })).every((id) => id !== 'broken-internal-links'));
      const all = await scanSeo(site.url, { ...opts, maxLinks: 10 });
      const broken = all.findings.find((f) => f.id === 'broken-internal-links');
      assert.match(broken?.title ?? '', /^2 broken/);
    } finally {
      await site.close();
    }
  });

  it('reads the declared charset', async () => {
    const title = 'Café société: ünïcödé title that is long enough';
    const site = await serve({
      '/': {
        headers: { 'content-type': 'text/html; charset=iso-8859-1' },
        body: Buffer.from(goodPage.replace('A tidy example page with a sensible title', title), 'latin1'),
      },
    });
    try {
      const result = await scanSeo(site.url, opts);
      assert.equal(result.metrics.title_length, title.length);
    } finally {
      await site.close();
    }
  });

  it('throws instead of scoring a file, an error page or an empty page', async () => {
    const site = await serve({
      '/data.json': { headers: { 'content-type': 'application/json' }, body: '{}' },
      '/blocked': { status: 403, ...html(), body: '<html><title>Access denied</title></html>' },
      '/challenge': { ...html(), body: '<html><head><title>Just a moment...</title></head></html>' },
      '/empty': { ...html(), body: '   ' },
    });
    try {
      await assert.rejects(scanSeo(`${site.url}/data.json`, opts), {
        code: 'not-a-page',
        message: /file \(application\/json\)/,
      });
      await assert.rejects(scanSeo(`${site.url}/blocked`, opts), { code: 'not-a-page', message: /HTTP 403.*firewall/ });
      await assert.rejects(scanSeo(`${site.url}/challenge`, opts), { code: 'not-a-page', message: /bot check/ });
      await assert.rejects(scanSeo(`${site.url}/empty`, opts), { code: 'not-a-page', message: /empty page/ });
    } finally {
      await site.close();
    }
  });
});
