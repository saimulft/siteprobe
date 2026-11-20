/** How serious a finding is. `info` findings are advisory and never lower the score. */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** The three kinds of scan. */
export type ScanType = 'security' | 'seo' | 'speed';

/** A problem (or advisory note) the scan found, with a hint on how to fix it. */
export interface Finding {
  /** Stable identifier, for example `missing-csp`. Safe to match on in CI. */
  id: string;
  category: string;
  title: string;
  description?: string;
  severity: Severity;
  /** What the scan saw: a header value, a count, a response status. */
  evidence: string;
  /** How to fix it. */
  remediation: string;
  /** OWASP Top 10 reference for security findings, otherwise null. */
  owasp: string | null;
}

/** A check that passed. */
export interface Pass {
  id: string;
  category: string;
  title: string;
  description: string;
  severity: 'pass';
  evidence: string;
  remediation: string;
  owasp: string | null;
}

/** Counts of findings by severity, plus how many checks passed. */
export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  passed: number;
  failed: number;
  total: number;
}

/** Letter grade for a score: A (90+), B (80+), C (70+), D (55+), otherwise F. */
export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

/** The result of one scan. Plain data, safe to pass to `JSON.stringify`. */
export interface ScanResult<T extends ScanType = ScanType> {
  /** The origin that was scanned, for example `https://example.com`. */
  target: string;
  /** ISO 8601 timestamp. */
  scanned_at: string;
  scan_type: T;
  summary: ScanSummary;
  /** 0 to 100: the share of scored checks that passed, minus a small cap on critical and high findings. */
  score: number;
  grade: Grade;
  /** Findings, most severe first. */
  findings: Finding[];
  passed: Pass[];
}

/** Numbers measured during an SEO scan. */
export interface SeoMetrics {
  title_length: number;
  description_length: number;
  h1_count: number;
  heading_count: number;
  image_count: number;
  internal_links: number;
  external_links: number;
  word_count: number;
  has_canonical: boolean;
  has_json_ld: boolean;
  has_og_tags: boolean;
  checks_passed: number;
  checks_failed: number;
}

/** Numbers measured during a speed scan. */
export interface SpeedMetrics {
  ttfb_ms: number;
  total_load_ms: number;
  html_bytes: number;
  redirect_count: number;
  script_count: number;
  stylesheet_count: number;
  image_count: number;
  third_party_hosts: number;
  resources_probed: number;
  checks_passed: number;
  checks_failed: number;
}

/** The result of {@link scanSecurity}. It has no `metrics`. */
export type SecurityScanResult = ScanResult<'security'>;
/** The result of {@link scanSeo}, with the numbers measured on the page. */
export type SeoScanResult = ScanResult<'seo'> & { metrics: SeoMetrics };
/** The result of {@link scanSpeed}, with the numbers measured during the scan. */
export type SpeedScanResult = ScanResult<'speed'> & { metrics: SpeedMetrics };

/** The shape of `fetch` that siteprobe needs. The global `fetch` fits. */
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Options shared by every scan. */
export interface ScanOptions {
  /** Sent as the User-Agent header. Default: `siteprobe/<version>`. */
  userAgent?: string;
  /**
   * Timeout for each request, in milliseconds. By default each kind of request has its own limit, between 3 and 15
   * seconds.
   */
  timeoutMs?: number;
  /** A `fetch` implementation to use instead of the global one. Handy in tests or behind a proxy. */
  fetch?: FetchLike;
  /**
   * Send the probes that go beyond ordinary page requests: an OPTIONS request, a forged Origin header, a redirect
   * parameter probe, and guesses at sensitive file and admin paths. Default: true. With `false` the scan only does
   * ordinary GET requests for the page, its own assets and the well-known files (robots.txt, sitemap.xml, security.txt),
   * and the checks that need a probe are skipped, not reported as passed.
   */
  active?: boolean;
  /**
   * The host your scan runs on or behind, when it shares an edge with the target (for example a Cloudflare Worker
   * scanning a site in its own zone). A request from there skips the zone's edge settings, so HSTS, the HTTP to HTTPS
   * redirect and compression can't be judged. Targets on that host or its subdomains skip those checks.
   */
  ownHost?: string;
  /** Allow localhost and private network addresses as the target. Default: false. */
  allowPrivateHosts?: boolean;
  /** Speed scan: the most redirects to follow before giving up. Default: 6. */
  maxRedirects?: number;
  /** SEO scan: how many distinct internal links to check for broken ones. Default: 6. */
  maxLinks?: number;
  /**
   * The most bytes to read from any response body. A longer body is cut off at this size and the rest is never
   * downloaded. A page that hits the cap gets an info finding, `body-truncated`. Default: 5 MiB.
   */
  maxBodyBytes?: number;
  /** Speed scan: how many stylesheets and scripts to download and time (40% stylesheets, the rest scripts). Default: 10. */
  maxAssetProbes?: number;
}

/** Options for {@link scan}. */
export interface ScanAllOptions extends ScanOptions {
  /** Which scans to run. Default: all three. */
  checks?: ScanType[];
}

/** The result of {@link scan}: one entry per scan that ran, and one error message per scan that failed. */
export interface ScanReport {
  /** The URL as given. */
  url: string;
  results: { security?: SecurityScanResult; seo?: SeoScanResult; speed?: SpeedScanResult };
  errors: Partial<Record<ScanType, string>>;
}

/** Why a scan could not run. */
export type ScanErrorCode = 'invalid-url' | 'private-host' | 'unreachable' | 'not-a-page';
