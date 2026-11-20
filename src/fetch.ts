import { ScanError } from './errors.ts';
import type { FetchLike, ScanOptions } from './types.ts';
import { VERSION } from './version.ts';

/** The resolved options every check works with. */
export interface Runtime {
  fetch: FetchLike;
  userAgent: string;
  timeoutMs: number | undefined;
  active: boolean;
  ownHost: string | undefined;
  maxRedirects: number;
  maxLinks: number;
  maxAssetProbes: number;
  maxBodyBytes: number;
}

/** The default for `maxBodyBytes`: 5 MiB. */
export const DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024;

export const DEFAULT_USER_AGENT = `siteprobe/${VERSION}`;

export function createRuntime(options: ScanOptions = {}): Runtime {
  return {
    fetch: options.fetch ?? ((input, init) => fetch(input, init)),
    userAgent: options.userAgent ?? DEFAULT_USER_AGENT,
    timeoutMs: options.timeoutMs,
    active: options.active ?? true,
    ownHost: options.ownHost,
    maxRedirects: options.maxRedirects ?? 6,
    maxLinks: options.maxLinks ?? 6,
    maxAssetProbes: options.maxAssetProbes ?? 10,
    maxBodyBytes: options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
  };
}

/** Request settings a check may pass: a plain header record keeps merging with the User-Agent simple. */
export interface RequestSettings {
  method?: string;
  redirect?: 'follow' | 'manual' | 'error';
  headers?: Record<string, string>;
}

/** The per-request limit: the caller's `timeoutMs` if set, otherwise the limit that suits the request. */
export function timeoutFor(rt: Runtime, fallbackMs: number): number {
  return rt.timeoutMs ?? fallbackMs;
}

/** Fetches with a timeout and the scanner's User-Agent. Resolves to null on a network error or a timeout. */
export async function safeFetch(
  rt: Runtime,
  url: string,
  options: RequestSettings = {},
  timeoutMs = 12000,
): Promise<Response | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutFor(rt, timeoutMs));
  try {
    const resp = await rt.fetch(url, {
      ...options,
      headers: { 'User-Agent': rt.userAgent, ...options.headers },
      signal: controller.signal,
    });
    clearTimeout(timer);
    return resp;
  } catch {
    clearTimeout(timer);
    return null;
  }
}

/**
 * A request from a Cloudflare Worker to its own zone skips the zone's edge settings, so a scan of that site can't see
 * HSTS, the HTTP to HTTPS redirect or compression. Other zones are fine. `ownHost` is the host the scan runs on.
 */
export function isOwnZone(hostname: string, ownHost: string | undefined): boolean {
  if (!ownHost) return false;
  const zone = ownHost.replace(/^www\./, '');
  return hostname === zone || hostname.endsWith(`.${zone}`);
}

/** Lets go of a response we won't read, so its connection can be reused or closed. */
export function discard(resp: Response | null | undefined): void {
  resp?.body?.cancel().catch(() => {});
}

/** A response body read up to a cap. */
export interface BoundedBody {
  bytes: Uint8Array;
  /** True if the body was longer than the cap and the rest was left unread. */
  truncated: boolean;
}

/**
 * Reads a body, stopping and cancelling the stream once it is longer than `maxBytes`. Throws if the stream fails
 * before the cap is reached, as `resp.text()` would.
 */
export async function readBody(resp: Response, maxBytes: number): Promise<BoundedBody> {
  const reader = resp.body?.getReader();
  if (!reader) return { bytes: new Uint8Array(0), truncated: false };
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
    if (total > maxBytes) {
      truncated = true;
      reader.cancel().catch(() => {});
      break;
    }
  }
  const bytes = new Uint8Array(Math.min(total, maxBytes));
  let offset = 0;
  for (const chunk of chunks) {
    const part = chunk.subarray(0, Math.max(0, bytes.length - offset));
    bytes.set(part, offset);
    offset += part.length;
  }
  return { bytes, truncated };
}

/** Like {@link readBody}, decoded as UTF-8. */
export async function readText(resp: Response, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  const { bytes, truncated } = await readBody(resp, maxBytes);
  return { text: new TextDecoder().decode(bytes), truncated };
}

/** The first part of a body, enough to recognise a file or page without downloading all of it. */
export async function readStart(resp: Response, limit = 64 * 1024): Promise<string> {
  const reader = resp.body?.getReader();
  if (!reader) return '';
  const decoder = new TextDecoder();
  let text = '';
  try {
    while (text.length < limit) {
      const { value, done } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    // Whatever arrived is still worth checking.
  }
  reader.cancel().catch(() => {});
  return text;
}

// Firewalls that answer "wait, we're checking you" with a success status. 202 with an empty body is a typical WAF
// challenge; 204 and 205 have no page to read either.
const NO_PAGE_STATUS = new Set([202, 204, 205]);
const BOT_CHECK_TITLE =
  /^(?:just a moment\W*$|attention required|access denied|verifying your connection|your request has been blocked|request (?:rejected|blocked|unsuccessful)|pardon our interruption|robot or human|are you (?:a )?(?:human|robot))/i;
const BOT_CHECK_MARKUP = /\bname=["']?js_challenge\b|\bbm-verify=|\b_cf_chl_opt\b/;

/** An error or block page says nothing about the site, so it gets this instead of a score. */
export function errorPageMessage(status: number): string {
  const why =
    status === 202 || status === 403 || status === 429 ? ', often a firewall blocking automated requests' : '';
  return `The site answered HTTP ${status} instead of a page${why}, so there is nothing to check.`;
}

/**
 * Why this response isn't the site's page, or null when it is. A 200 doesn't prove it: some firewalls answer 200 with
 * "Your request has been blocked", or with a JavaScript challenge.
 */
export function notThePageMessage(status: number, html: string): string | null {
  if (status >= 400 || NO_PAGE_STATUS.has(status)) return errorPageMessage(status);
  const title = /<title\b[^>]*>([^<]*)/i.exec(html)?.[1]?.trim() || '';
  if (BOT_CHECK_TITLE.test(title) || BOT_CHECK_MARKUP.test(html)) {
    return 'The site showed a firewall or bot check instead of its page, so there is nothing to check.';
  }
  return null;
}

/** True for localhost, loopback, link-local and private network addresses. */
export function isPrivateHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host.includes(':')) {
    // IPv6: loopback, unspecified, unique local (fc00::/7), link-local (fe80::/10), and IPv4-mapped addresses.
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host)?.[1];
    if (mapped) return isPrivateHost(mapped);
    return host === '::1' || host === '::' || /^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host);
  }
  return (
    /^0\./.test(host) ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host)
  );
}

/**
 * Turns what the caller typed into a URL to scan. A missing scheme means https. Refuses localhost and private
 * addresses unless `allowPrivateHosts` is set.
 */
export function resolveScanTarget(rawUrl: string | URL, options: { allowPrivateHosts?: boolean } = {}): URL {
  const trimmed = (typeof rawUrl === 'string' ? rawUrl : rawUrl.href).trim();
  if (!trimmed) throw new ScanError('A URL is required', 'invalid-url');

  let targetUrl: URL;
  try {
    const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    targetUrl = new URL(normalized);
  } catch {
    throw new ScanError('Invalid URL: please include a valid domain (e.g. example.com)', 'invalid-url');
  }

  if (!options.allowPrivateHosts && isPrivateHost(targetUrl.hostname)) {
    throw new ScanError(
      'Scanning internal or private addresses is not permitted (set allowPrivateHosts to allow it)',
      'private-host',
    );
  }

  return targetUrl;
}
