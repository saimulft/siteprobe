import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { secureSite, weakSite } from './fixtures.ts';
import type { Fixture } from './server.ts';

const root = fileURLToPath(new URL('..', import.meta.url));

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Runs the CLI from source in a child process. It has to be async: the fixture servers live in this process. */
function siteprobe(...args: string[]): Promise<Run> {
  return new Promise((resolve) => {
    execFile(process.execPath, ['src/cli.ts', ...args], { cwd: root, timeout: 60_000 }, (error, stdout, stderr) => {
      const code = error ? (typeof error.code === 'number' ? error.code : 1) : 0;
      resolve({ code, stdout, stderr });
    });
  });
}

describe('siteprobe CLI', () => {
  let weak: Fixture;
  let secure: Fixture;
  before(async () => {
    [weak, secure] = await Promise.all([weakSite(), secureSite()]);
  });
  after(async () => {
    await Promise.all([weak.close(), secure.close()]);
  });

  it('prints help and the version', async () => {
    const help = await siteprobe('--help');
    assert.equal(help.code, 0);
    assert.match(help.stdout, /Usage\n\s+siteprobe <url>/);
    for (const flag of ['--only', '--json', '--fail-on', '--no-active', '--timeout']) {
      assert.ok(help.stdout.includes(flag), flag);
    }
    const version = await siteprobe('--version');
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    assert.equal(version.stdout.trim(), pkg.version);
  });

  it('exits 2 on usage errors', async () => {
    const cases: [string[], RegExp][] = [
      [[], /Missing <url>/],
      [['a.example', 'b.example'], /exactly one <url>/],
      [['a.example', '--only', 'security,nope'], /--only/],
      [['a.example', '--fail-on', 'severe'], /--fail-on/],
      [['a.example', '--timeout', 'soon'], /--timeout/],
      [['a.example', '--timeout', '0'], /--timeout/],
      [['a.example', '--wat'], /wat/],
      [['http://127.0.0.1:1'], /private addresses.*allowPrivateHosts/],
    ];
    for (const [args, message] of cases) {
      const run = await siteprobe(...args);
      assert.equal(run.code, 2, `siteprobe ${args.join(' ')}`);
      assert.equal(run.stdout, '');
      assert.match(run.stderr, message);
    }
  });

  it('prints one line per scan, then findings by severity with fix hints, and exits 1 on a high finding', async () => {
    const run = await siteprobe(weak.url, '--allow-private');
    assert.equal(run.code, 1);
    const lines = run.stdout.split('\n');
    assert.match(lines[0] ?? '', /^siteprobe http:\/\/127\.0\.0\.1:\d+$/);
    assert.match(run.stdout, /^security\s+\d+\/100\s+[A-F]\s+/m);
    assert.match(run.stdout, /^seo\s+\d+\/100\s+[A-F]\s+/m);
    assert.match(run.stdout, /^speed\s+\d+\/100\s+[A-F]\s+/m);
    assert.match(run.stdout, /^CRITICAL \(\d+\)$/m);
    assert.match(run.stdout, /^HIGH \(\d+\)$/m);
    assert.match(run.stdout, /\[security\] Content-Security-Policy contains .*\(weak-csp\)\n\s+Fix: /);
    assert.ok(
      run.stdout.indexOf('CRITICAL') < run.stdout.indexOf('HIGH') &&
        run.stdout.indexOf('HIGH') < run.stdout.indexOf('MEDIUM'),
    );
    assert.match(run.stdout, /info finding\(s\) hidden/);
  });

  it('lists info findings with --verbose', async () => {
    const run = await siteprobe(weak.url, '--allow-private', '--only', 'security', '--verbose', '--fail-on', 'none');
    assert.match(run.stdout, /^INFO \(\d+\)$/m);
    assert.doesNotMatch(run.stdout, /hidden/);
  });

  it('exits 0 with --fail-on none, or when nothing reaches the threshold', async () => {
    assert.equal((await siteprobe(weak.url, '--allow-private', '--fail-on', 'none')).code, 0);
    const clean = await siteprobe(secure.url, '--allow-private', '--only', 'security', '--fail-on', 'low');
    assert.equal(clean.code, 0, clean.stdout);
    assert.match(clean.stdout, /^security\s+\d+\/100\s+A\s+/m);
  });

  it('checks --fail-on levels against the worst finding', async () => {
    // The weak fixture has high and critical security findings, but nothing worse than medium for speed alone.
    assert.equal((await siteprobe(weak.url, '--allow-private', '--only', 'security', '--fail-on', 'critical')).code, 1);
    const speed = await siteprobe(weak.url, '--allow-private', '--only', 'speed', '--fail-on', 'critical');
    assert.equal(speed.code, 0, speed.stdout);
  });

  it('prints the full report as JSON with --json, limited by --only', async () => {
    const run = await siteprobe(weak.url, '--allow-private', '--json', '--only', 'security,seo', '--fail-on', 'none');
    assert.equal(run.code, 0);
    const report = JSON.parse(run.stdout) as {
      url: string;
      results: Record<string, { scan_type: string; findings: unknown[] }>;
      errors: object;
    };
    assert.deepEqual(Object.keys(report.results).sort(), ['security', 'seo']);
    assert.equal(report.results.security?.scan_type, 'security');
    assert.ok((report.results.security?.findings.length ?? 0) > 5);
    assert.deepEqual(report.errors, {});
  });

  it('sends only ordinary GET requests with --no-active', async () => {
    const site = await weakSite();
    try {
      const run = await siteprobe(
        site.url,
        '--allow-private',
        '--no-active',
        '--only',
        'security,speed',
        '--fail-on',
        'none',
      );
      assert.equal(run.code, 0);
      assert.ok(site.hits.length > 0);
      assert.ok(site.hits.every((hit) => hit.method === 'GET'));
      assert.ok(site.hits.every((hit) => hit.path !== '/.env' && !hit.headers.origin && hit.path !== '/cdn-cgi/trace'));
    } finally {
      await site.close();
    }
  });

  it('sets the User-Agent to siteprobe/<version>', async () => {
    const site = await secureSite();
    try {
      await siteprobe(site.url, '--allow-private', '--only', 'seo');
      assert.ok(
        site.hits.length > 0 &&
          site.hits.every((hit) => /^siteprobe\/\d+\.\d+\.\d+$/.test(String(hit.headers['user-agent']))),
      );
    } finally {
      await site.close();
    }
  });

  it('reports a site it cannot reach and exits 1', async () => {
    const gone = await secureSite();
    await gone.close();
    const run = await siteprobe(gone.url, '--allow-private', '--timeout', '2000');
    assert.equal(run.code, 1);
    assert.match(run.stdout, /security scan failed: Could not reach the site/);
    assert.match(run.stdout, /^security\s+failed$/m);
  });
});
