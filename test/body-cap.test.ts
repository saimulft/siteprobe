import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scanSecurity, scanSeo, scanSpeed } from '../src/index.ts';
import { readBody } from '../src/fetch.ts';
import { goodPage } from './fixtures.ts';
import { html, serve, type Fixture } from './server.ts';

const opts = { allowPrivateHosts: true };
const ids = (result: { findings: { id: string }[] }) => result.findings.map((f) => f.id);

/** A response made of the given chunks, which records whether the reader gave up before the end. */
function streamOf(chunks: Uint8Array[]): { resp: Response; state: { cancelled: boolean } } {
  const state = { cancelled: false };
  let next = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      const chunk = chunks[next++];
      if (chunk) controller.enqueue(chunk);
      else controller.close();
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { resp: new Response(body), state };
}

describe('readBody', () => {
  const chunk = (size: number) => new Uint8Array(size).fill(97);

  it('returns a body at or under the cap whole', async () => {
    const { bytes, truncated } = await readBody(streamOf([chunk(40), chunk(60)]).resp, 100);
    assert.equal(bytes.length, 100);
    assert.equal(truncated, false);
    assert.equal((await readBody(new Response(null), 100)).bytes.length, 0);
  });

  it('cuts a longer body at the cap, across chunks, and cancels the stream', async () => {
    const { resp, state } = streamOf([chunk(60), chunk(60), chunk(60)]);
    const { bytes, truncated } = await readBody(resp, 100);
    assert.equal(bytes.length, 100);
    assert.equal(truncated, true);
    assert.equal(state.cancelled, true);
  });
});

describe('maxBodyBytes', () => {
  const closers: (() => Promise<void>)[] = [];
  const track = (site: Fixture): Fixture => {
    closers.push(site.close);
    return site;
  };
  after(async () => {
    await Promise.all(closers.map((close) => close()));
  });

  /** A server whose home page never ends. It stops writing when the client hangs up, and counts what it sent. */
  async function endless(): Promise<{ url: string; sent: () => number; closed: () => boolean }> {
    let sent = 0;
    let closed = false;
    const piece = Buffer.from('<p>' + 'word '.repeat(10_000) + '</p>');
    const server = createServer((req, res) => {
      if (req.url !== '/') {
        res.writeHead(404).end('no');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.write('<html lang="en"><head><title>Endless page that goes on and on</title></head><body>');
      const pump = () => {
        while (!closed && sent < 500 * 1024 * 1024) {
          sent += piece.length;
          if (!res.write(piece)) return void res.once('drain', pump);
        }
      };
      res.on('close', () => (closed = true));
      pump();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    closers.push(
      () =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        }),
    );
    return {
      url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      sent: () => sent,
      closed: () => closed,
    };
  }

  it('stops reading a page that never ends, hangs up, and says so', async () => {
    const site = await endless();
    const result = await scanSecurity(site.url, { ...opts, maxBodyBytes: 200_000 });
    assert.ok(ids(result).includes('body-truncated'), ids(result).join(', '));
    assert.equal(result.findings.find((f) => f.id === 'body-truncated')?.severity, 'info');
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.ok(site.closed(), 'the connection was closed');
    assert.ok(site.sent() < 20 * 1024 * 1024, `sent ${site.sent()} bytes`);
  });

  it('gives a sensible SEO result from a cut-off page', async () => {
    const long = goodPage.replace('</main>', `<p>${'filler words '.repeat(40_000)}</p></main>`);
    const site = track(await serve({ '/': { ...html(), body: long } }));
    const full = await scanSeo(site.url, opts);
    const cut = await scanSeo(site.url, { ...opts, maxBodyBytes: 20_000 });
    assert.ok(!ids(full).includes('body-truncated'));
    assert.ok(ids(cut).includes('body-truncated'));
    assert.ok(cut.metrics.word_count < full.metrics.word_count);
    assert.equal(cut.metrics.h1_count, 1);
    assert.equal(cut.scan_type, 'seo');
  });

  it('counts a cut-off page as at least the cap in the speed scan, so huge-html still fires', async () => {
    const big = `<html lang="en"><head><title>Big</title></head><body><!-- ${'x'.repeat(2 * 1024 * 1024)} --></body></html>`;
    const site = track(await serve({ '/': { ...html(), body: big } }));
    const cap = 1024 * 1024;
    const result = await scanSpeed(site.url, { ...opts, maxBodyBytes: cap });
    assert.ok(result.metrics.html_bytes >= cap, `html_bytes ${result.metrics.html_bytes}`);
    assert.ok(ids(result).includes('huge-html'));
    assert.ok(ids(result).includes('body-truncated'));
    assert.ok(!result.passed.some((p) => p.id === 'pass-html-size'));
  });

  it('defaults to 5 MiB and leaves ordinary pages alone', async () => {
    const huge = `<html lang="en"><head><title>Huge</title></head><body><!-- ${'x'.repeat(6 * 1024 * 1024)} --></body></html>`;
    const site = track(await serve({ '/': { ...html(), body: huge } }));
    const result = await scanSpeed(site.url, opts);
    assert.ok(result.metrics.html_bytes >= 5 * 1024 * 1024);
    assert.ok(ids(result).includes('body-truncated'));

    const normal = track(await serve({ '/': { ...html(), body: goodPage } }));
    assert.ok(!ids(await scanSpeed(normal.url, opts)).includes('body-truncated'));
    assert.ok(!ids(await scanSecurity(normal.url, opts)).includes('body-truncated'));
  });

  it('is set from the CLI with --max-body', async () => {
    const site = track(await serve({ '/': { ...html(), body: goodPage } }));
    const root = fileURLToPath(new URL('..', import.meta.url));
    const run = (...args: string[]) =>
      new Promise<{ code: number; stdout: string; stderr: string }>((resolve) =>
        execFile(process.execPath, ['src/cli.ts', ...args], { cwd: root }, (error, stdout, stderr) =>
          resolve({ code: error ? Number(error.code ?? 1) : 0, stdout, stderr }),
        ),
      );

    const cut = await run(
      site.url,
      '--allow-private',
      '--only',
      'seo',
      '--max-body',
      '500',
      '--json',
      '--fail-on',
      'none',
    );
    assert.equal(cut.code, 0);
    assert.ok(cut.stdout.includes('"body-truncated"'));
    const bad = await run(site.url, '--allow-private', '--max-body', '0');
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /--max-body/);
  });
});
