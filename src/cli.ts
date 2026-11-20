#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { ScanError } from './errors.ts';
import { scan } from './scan.ts';
import type { Finding, ScanReport, ScanType, Severity } from './types.ts';
import { VERSION } from './version.ts';

const SCAN_TYPES: ScanType[] = ['security', 'seo', 'speed'];
const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const FAIL_LEVELS = ['critical', 'high', 'medium', 'low', 'none'] as const;
type FailLevel = (typeof FAIL_LEVELS)[number];

const HELP = `siteprobe ${VERSION}: scan a website for security, SEO and speed problems

Usage
  siteprobe <url> [options]

Options
  --only <list>        Comma-separated scans to run: security, seo, speed (default: all three)
  --json               Print the full report as JSON
  --fail-on <level>    Exit 1 if a finding is at or above this severity: critical, high (default), medium, low,
                       or none to never fail on findings
  --no-active          Send only ordinary GET requests (skip OPTIONS, forged Origin, redirect and file/path probes)
  --timeout <ms>       Timeout for each request, in milliseconds (default: 3 to 15 seconds, depending on the request)
  --max-body <bytes>   Most bytes to read from any response (default: 5242880, 5 MiB)
  --allow-private      Allow localhost and private network addresses
  --verbose            Also list info-level findings
  -v, --version        Print the version
  -h, --help           Print this help

Exit codes
  0  No finding at or above --fail-on
  1  A finding at or above --fail-on, or a scan could not run (site unreachable, blocked, not a page)
  2  Usage error

Only scan sites you own or are allowed to test.
`;

class UsageError extends Error {}

interface Cli {
  url: string;
  only: ScanType[];
  json: boolean;
  failOn: FailLevel;
  active: boolean;
  timeoutMs: number | undefined;
  maxBodyBytes: number | undefined;
  allowPrivate: boolean;
  verbose: boolean;
}

function parseCli(argv: string[]): Cli | 'help' | 'version' {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        only: { type: 'string' },
        json: { type: 'boolean' },
        'fail-on': { type: 'string' },
        'no-active': { type: 'boolean' },
        timeout: { type: 'string' },
        'max-body': { type: 'string' },
        'allow-private': { type: 'boolean' },
        verbose: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }

  const { values, positionals } = parsed;
  if (values.help) return 'help';
  if (values.version) return 'version';
  if (positionals.length !== 1 || !positionals[0]) {
    throw new UsageError(positionals.length === 0 ? 'Missing <url>.' : 'Expected exactly one <url>.');
  }

  let only = SCAN_TYPES;
  if (values.only !== undefined) {
    const names = values.only
      .split(',')
      .map((name) => name.trim().toLowerCase())
      .filter(Boolean);
    const unknown = names.filter((name) => !SCAN_TYPES.includes(name as ScanType));
    if (names.length === 0 || unknown.length > 0) {
      throw new UsageError(
        `--only takes a comma-separated list of ${SCAN_TYPES.join(', ')}${unknown.length > 0 ? ` (got "${unknown.join(', ')}")` : ''}.`,
      );
    }
    only = SCAN_TYPES.filter((type) => names.includes(type));
  }

  const failOn = values['fail-on'] ?? 'high';
  if (!FAIL_LEVELS.includes(failOn as FailLevel)) {
    throw new UsageError(`--fail-on takes one of ${FAIL_LEVELS.join(', ')} (got "${failOn}").`);
  }

  let timeoutMs: number | undefined;
  if (values.timeout !== undefined) {
    timeoutMs = Number(values.timeout);
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
      throw new UsageError(`--timeout takes a positive number of milliseconds (got "${values.timeout}").`);
    }
  }

  let maxBodyBytes: number | undefined;
  if (values['max-body'] !== undefined) {
    maxBodyBytes = Number(values['max-body']);
    if (!Number.isInteger(maxBodyBytes) || maxBodyBytes <= 0) {
      throw new UsageError(`--max-body takes a positive number of bytes (got "${values['max-body']}").`);
    }
  }

  return {
    url: positionals[0],
    only,
    json: !!values.json,
    failOn: failOn as FailLevel,
    active: !values['no-active'],
    timeoutMs,
    maxBodyBytes,
    allowPrivate: !!values['allow-private'],
    verbose: !!values.verbose,
  };
}

/** Findings from every scan that ran, tagged with the scan they came from. */
function collectFindings(report: ScanReport): { scan: ScanType; finding: Finding }[] {
  return SCAN_TYPES.flatMap((type) =>
    (report.results[type]?.findings ?? []).map((finding) => ({ scan: type, finding })),
  );
}

function summaryLine(type: ScanType, report: ScanReport): string {
  const result = report.results[type];
  if (!result) return `${type.padEnd(8)}  failed`;
  const { summary } = result;
  const counts = SEVERITIES.filter((severity) => summary[severity] > 0).map(
    (severity) => `${summary[severity]} ${severity}`,
  );
  counts.push(`${summary.passed} passed`);
  return `${type.padEnd(8)}  ${String(result.score).padStart(3)}/100  ${result.grade}  ${counts.join(', ')}`;
}

/** The human-readable report: one line per scan, then the findings grouped by severity with their fix hints. */
function formatReport(report: ScanReport, options: { verbose?: boolean } = {}): string {
  const lines: string[] = [];
  const ran = SCAN_TYPES.filter((type) => report.results[type] || report.errors[type]);
  const target = (report.results.security ?? report.results.seo ?? report.results.speed)?.target ?? report.url;

  lines.push(`siteprobe ${target}`, '');
  for (const type of ran) lines.push(summaryLine(type, report));

  const all = collectFindings(report);
  let hiddenInfo = 0;
  for (const severity of SEVERITIES) {
    const group = all.filter(({ finding }) => finding.severity === severity);
    if (group.length === 0) continue;
    if (severity === 'info' && !options.verbose) {
      hiddenInfo = group.length;
      continue;
    }
    lines.push('', `${severity.toUpperCase()} (${group.length})`);
    for (const { scan: type, finding } of group) {
      lines.push(`  [${type}] ${finding.title} (${finding.id})`);
      lines.push(`      Fix: ${finding.remediation}`);
    }
  }
  if (hiddenInfo > 0) lines.push('', `${hiddenInfo} info finding(s) hidden. Use --verbose to list them.`);

  for (const type of ran) {
    const message = report.errors[type];
    if (message) lines.push('', `${type} scan failed: ${message}`);
  }

  return lines.join('\n') + '\n';
}

/** Runs the CLI and resolves to its exit code. */
async function main(argv: string[]): Promise<number> {
  let cli;
  try {
    cli = parseCli(argv);
  } catch (error) {
    process.stderr.write(
      `siteprobe: ${error instanceof Error ? error.message : String(error)}\nRun siteprobe --help for usage.\n`,
    );
    return 2;
  }
  if (cli === 'help') {
    process.stdout.write(HELP);
    return 0;
  }
  if (cli === 'version') {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  let report: ScanReport;
  try {
    report = await scan(cli.url, {
      checks: cli.only,
      active: cli.active,
      timeoutMs: cli.timeoutMs,
      maxBodyBytes: cli.maxBodyBytes,
      allowPrivateHosts: cli.allowPrivate,
    });
  } catch (error) {
    if (error instanceof ScanError && (error.code === 'invalid-url' || error.code === 'private-host')) {
      process.stderr.write(`siteprobe: ${error.message}\n`);
      return 2;
    }
    process.stderr.write(`siteprobe: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }

  if (cli.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatReport(report, { verbose: cli.verbose }));
  }

  const failed = Object.keys(report.errors).length > 0;
  if (failed && cli.json) {
    for (const [type, message] of Object.entries(report.errors))
      process.stderr.write(`siteprobe: ${type} scan failed: ${message}\n`);
  }
  if (failed) return 1;

  if (cli.failOn !== 'none') {
    const limit = SEVERITIES.indexOf(cli.failOn);
    const hit = collectFindings(report).some(({ finding }) => SEVERITIES.indexOf(finding.severity) <= limit);
    if (hit) return 1;
  }
  return 0;
}

process.exitCode = await main(process.argv.slice(2));
