import { resolveScanTarget } from './fetch.ts';
import { scanSecurity } from './security.ts';
import { scanSeo } from './seo.ts';
import { scanSpeed } from './speed.ts';
import type { ScanAllOptions, ScanReport, ScanType } from './types.ts';

const ALL_CHECKS: ScanType[] = ['security', 'seo', 'speed'];

function messageOf(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

/**
 * Runs several scans against one URL. A scan that fails (the site is down, the page is a block page) lands in
 * `errors` and the others still run. An invalid or private URL throws before anything is sent.
 *
 * Security and SEO run side by side. Speed runs last, on its own, so the other scans' requests don't skew its timings.
 *
 * @example
 * const report = await scan('https://example.com', { checks: ['security', 'seo'] });
 * console.log(report.results.security?.score, report.errors);
 */
export async function scan(url: string | URL, options: ScanAllOptions = {}): Promise<ScanReport> {
  const { checks = ALL_CHECKS, ...scanOptions } = options;
  resolveScanTarget(url, scanOptions);

  const wanted = ALL_CHECKS.filter((check) => checks.includes(check));
  const report: ScanReport = { url: typeof url === 'string' ? url : url.href, results: {}, errors: {} };

  const run = async (check: ScanType) => {
    try {
      if (check === 'security') report.results.security = await scanSecurity(url, scanOptions);
      else if (check === 'seo') report.results.seo = await scanSeo(url, scanOptions);
      else report.results.speed = await scanSpeed(url, scanOptions);
    } catch (error) {
      report.errors[check] = messageOf(error);
    }
  };

  await Promise.all(wanted.filter((check) => check !== 'speed').map(run));
  if (wanted.includes('speed')) await run('speed');

  return report;
}
