import { ScanError } from './errors.ts';
import {
  createRuntime,
  isOwnZone,
  readBody,
  readText,
  notThePageMessage,
  resolveScanTarget,
  safeFetch,
  timeoutFor,
  type Runtime,
} from './fetch.ts';
import { readTags } from './html.ts';
import { complementPasses, finalizeScan, truncatedFinding, uniqueFindings } from './results.ts';
import { runExtendedSpeedChecks, SPEED_PASS_DEFS, type HtmlAssets, type ResourceProbe } from './speed-extended.ts';
import type { Finding, ScanOptions, SpeedScanResult } from './types.ts';

// Without this header a Worker's fetch hides the encoding even when the origin compresses.
const ACCEPT_ENCODING = 'gzip, br';
const ENCODED = /gzip|br|deflate|zstd/i;
const ASSET_TAGS = new Set(['script', 'style', 'link', 'img']);

function finding(partial: Omit<Finding, 'owasp'> & { owasp?: string | null }): Finding {
  return { owasp: null, ...partial };
}

function formatMs(ms: number): string {
  return `${Math.round(ms)}ms`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

interface TimedDocument {
  resp: Response;
  body: string;
  redirectCount: number;
  redirectMs: number;
  ttfbMs: number;
  totalMs: number;
  finalUrl: string;
  /** True if the body was longer than `maxBodyBytes` and was cut off. */
  truncated: boolean;
}

/** Fetch document with redirect chain timing */
async function fetchDocumentWithTiming(rt: Runtime, url: string): Promise<TimedDocument> {
  let current = url;
  let redirectCount = 0;
  let redirectMs = 0;

  for (let hop = 0; hop <= rt.maxRedirects; hop++) {
    const hopStart = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutFor(rt, 15000));

    let resp: Response;
    try {
      resp = await rt.fetch(current, {
        redirect: 'manual',
        headers: {
          'User-Agent': rt.userAgent,
          Accept: 'text/html,application/xhtml+xml',
          'Accept-Encoding': ACCEPT_ENCODING,
        },
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      throw new ScanError(err instanceof Error && err.message ? err.message : 'Failed to reach the URL', 'unreachable');
    }
    clearTimeout(timer);

    const headerMs = performance.now() - hopStart;

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get('location');
      if (!loc || hop >= rt.maxRedirects) {
        return {
          resp,
          body: '',
          redirectCount,
          redirectMs,
          ttfbMs: headerMs,
          totalMs: headerMs,
          finalUrl: current,
          truncated: false,
        };
      }
      resp.body?.cancel().catch(() => {});
      redirectCount++;
      redirectMs += headerMs;
      current = new URL(loc, current).href;
      continue;
    }

    const { text: body, truncated } = await readText(resp, rt.maxBodyBytes);
    const totalMs = performance.now() - hopStart;

    return { resp, body, redirectCount, redirectMs, ttfbMs: headerMs, totalMs, finalUrl: current, truncated };
  }

  throw new ScanError('Too many redirects', 'unreachable');
}

/** How a browser treats a script's type: classic runs in place, module waits like defer, anything else is data (JSON-LD). */
function scriptKind(type = ''): 'module' | 'classic' | 'data' {
  const value = type.trim().toLowerCase();
  if (value === 'module') return 'module';
  if (!value || /^(?:text|application)\/(?:x-)?(?:java|ecma|j|live)script/.test(value)) return 'classic';
  return 'data';
}

function parseHtmlAssets(html: string, pageUrl: string, maxAssetProbes: number): HtmlAssets {
  const origin = new URL(pageUrl).origin;
  const absolute = (href: string): string | null => {
    try {
      return new URL(href.replace(/&amp;/g, '&'), pageUrl).href;
    } catch {
      return null;
    }
  };
  const isString = (value: string | null): value is string => value !== null;
  const sumText = (tags: { textLength: number }[]) => tags.reduce((total, tag) => total + tag.textLength, 0);

  const tags = readTags(html, ASSET_TAGS);
  const scripts = tags.filter((tag) => tag.name === 'script' && scriptKind(tag.attrs.type) !== 'data');
  const images = tags.filter((tag) => tag.name === 'img').map((tag) => tag.attrs);
  const links = tags.filter((tag) => tag.name === 'link');
  const linksWithRel = (...names: string[]) =>
    links.filter((tag) =>
      (tag.attrs.rel || '')
        .toLowerCase()
        .split(/\s+/)
        .some((token) => names.includes(token)),
    );

  // Browsers skip nomodule scripts, so they cost nothing.
  const linkedScripts = scripts.filter((tag) => tag.attrs.src && !('nomodule' in tag.attrs));
  const externalScripts = linkedScripts.map((tag) => absolute(tag.attrs.src ?? '')).filter(isString);

  // Only a classic file with no async or defer makes the browser stop and download. An inline script has nothing to
  // download (large-inline-js covers its weight), and defer does nothing on one.
  const blockingHeadScripts = linkedScripts.filter(
    (tag) =>
      tag.inHead && scriptKind(tag.attrs.type) === 'classic' && !('async' in tag.attrs) && !('defer' in tag.attrs),
  );

  const stylesheets = linksWithRel('stylesheet').filter((tag) => !/\balternate\b/i.test(tag.attrs.rel ?? ''));
  const blockingStylesheets = stylesheets.filter(
    (tag) => !/^\s*print\s*$/i.test(tag.attrs.media || '') && !('disabled' in tag.attrs),
  );
  const stylesheetHrefs = stylesheets.map((tag) => absolute(tag.attrs.href || '')).filter(isString);

  // Only the font CSS this scan can read: inline @font-face rules and Google Fonts links. Any other stylesheet may set
  // font-display, so a page that merely mentions a font host (a preconnect, say) can't be judged from here.
  const fontSources = [
    ...(html.match(/@font-face\s*\{[^}]*\}/gi) || []),
    ...stylesheetHrefs.filter((href) => /fonts\.googleapis\.com\/css/i.test(href)),
  ];
  const blockingFonts = fontSources.filter(
    (source) => !/font-display\s*:\s*(?:swap|optional|fallback)|[?&]display=(?:swap|optional|fallback)/i.test(source),
  );

  const inlineScriptBytes = sumText(scripts.filter((tag) => !('src' in tag.attrs)));
  const inlineStyleBytes = sumText(tags.filter((tag) => tag.name === 'style'));

  const imgWithoutLazy = images.filter((attrs) => (attrs.loading || '').toLowerCase() !== 'lazy');
  const imgWithoutDims = images.filter(
    (attrs) => !('width' in attrs) && !('height' in attrs) && !/width|height/i.test(attrs.style || ''),
  );

  const thirdPartyHosts = new Set<string>();
  for (const href of externalScripts) {
    try {
      const u = new URL(href);
      if (u.origin !== origin) thirdPartyHosts.add(u.hostname);
    } catch {
      /* skip */
    }
  }

  // Stylesheets get 40% of the sample and scripts the rest: 4 and 6 by default.
  const stylesheetSample = Math.ceil(maxAssetProbes * 0.4);

  return {
    externalScriptCount: externalScripts.length,
    stylesheetCount: stylesheets.length,
    blockingStylesheetCount: blockingStylesheets.length,
    imageCount: images.length,
    blockingHeadScripts: blockingHeadScripts.length,
    blockingScriptUrls: blockingHeadScripts
      .slice(0, 3)
      .map((tag) => absolute(tag.attrs.src ?? ''))
      .filter(isString),
    imgWithoutLazy: imgWithoutLazy.length,
    imgWithoutDims: imgWithoutDims.length,
    inlineScriptBytes,
    inlineStyleBytes,
    preconnectCount: linksWithRel('preconnect', 'dns-prefetch').length,
    resourceHintCount: linksWithRel('preload', 'prefetch', 'modulepreload').length,
    hasFavicon: linksWithRel('icon', 'apple-touch-icon').length > 0,
    fontSourceCount: fontSources.length,
    blockingFontCount: blockingFonts.length,
    thirdPartyHosts: [...thirdPartyHosts],
    externalScripts,
    stylesheetHrefs,
    externalScriptsUrls: externalScripts.slice(0, maxAssetProbes - stylesheetSample),
    stylesheetUrls: stylesheetHrefs.slice(0, stylesheetSample),
  };
}

/**
 * Some CDNs compress on the way to the browser, after a Worker's fetch, so a missing Content-Encoding proves nothing
 * for a site behind one. Every host behind Cloudflare answers /cdn-cgi/trace with an fl= line. So this asks once per
 * host, only when the header is missing, and says true only when the host is clearly not behind Cloudflare, the one
 * case where a missing header means uncompressed. With the probes off it never asks and never judges.
 */
function compressionJudge(rt: Runtime): (url: string) => Promise<boolean> {
  const answers = new Map<string, Promise<boolean>>();
  const ask = async (origin: string): Promise<boolean> => {
    const resp = await safeFetch(rt, `${origin}/cdn-cgi/trace`, { redirect: 'manual' }, 4000);
    if (!resp || resp.status === 403) return false;
    if (resp.status !== 200) {
      resp.body?.cancel().catch(() => {});
      return true;
    }
    return !/^fl=/m.test(
      await readText(resp, rt.maxBodyBytes).then(
        (r) => r.text,
        () => 'fl=',
      ),
    );
  };
  return async (url) => {
    if (!rt.active) return false;
    const { origin, hostname } = new URL(url);
    if (isOwnZone(hostname, rt.ownHost)) return false;
    let answer = answers.get(origin);
    if (!answer) {
      answer = ask(origin);
      answers.set(origin, answer);
    }
    return answer;
  };
}

async function probeResource(rt: Runtime, url: string): Promise<ResourceProbe> {
  const start = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutFor(rt, 8000));
  try {
    const resp = await rt.fetch(url, {
      method: 'GET',
      redirect: 'follow',
      headers: { 'User-Agent': rt.userAgent, 'Accept-Encoding': ACCEPT_ENCODING },
      signal: controller.signal,
    });
    const headerMs = performance.now() - start;
    const { bytes } = await readBody(resp, rt.maxBodyBytes);
    const totalMs = performance.now() - start;
    clearTimeout(timer);
    return {
      url,
      ok: resp.ok,
      status: resp.status,
      ttfbMs: Math.round(headerMs),
      totalMs: Math.round(totalMs),
      bytes: bytes.byteLength,
      compressed: ENCODED.test(resp.headers.get('content-encoding') || ''),
      cacheControl: resp.headers.get('cache-control') || '',
    };
  } catch {
    clearTimeout(timer);
    return { url, ok: false, error: true };
  }
}

function analyzeMainDocument(
  resp: Response,
  htmlBytes: number,
  htmlUncompressed: boolean,
  timing: { ttfbMs: number; totalMs: number },
  redirectCount: number,
): Finding[] {
  const findings: Finding[] = [];
  const { ttfbMs, totalMs } = timing;
  const cacheControl = resp.headers.get('cache-control') || '';

  if (ttfbMs > 1200) {
    findings.push(
      finding({
        id: 'slow-ttfb-critical',
        category: 'Server Response',
        title: `Very slow Time to First Byte (${formatMs(ttfbMs)})`,
        description:
          'TTFB measures how long the server takes to start sending the page. Values over 1.2s hurt Core Web Vitals and perceived load speed.',
        severity: 'high',
        evidence: `TTFB: ${formatMs(ttfbMs)} (recommended: under 800ms)`,
        remediation:
          'Optimize server-side rendering, use a CDN, enable edge caching, review database queries, and consider upgrading hosting.',
      }),
    );
  } else if (ttfbMs > 800) {
    findings.push(
      finding({
        id: 'slow-ttfb',
        category: 'Server Response',
        title: `Slow Time to First Byte (${formatMs(ttfbMs)})`,
        description: 'Your server is taking longer than recommended to respond with the first byte of HTML.',
        severity: 'medium',
        evidence: `TTFB: ${formatMs(ttfbMs)} (recommended: under 800ms)`,
        remediation: 'Add caching, use a CDN, and profile slow backend logic.',
      }),
    );
  } else if (ttfbMs > 600) {
    findings.push(
      finding({
        id: 'ttfb-warning',
        category: 'Server Response',
        title: `TTFB could be improved (${formatMs(ttfbMs)})`,
        description: 'TTFB is acceptable but above the 600ms threshold Google recommends for good UX.',
        severity: 'low',
        evidence: `TTFB: ${formatMs(ttfbMs)}`,
        remediation: 'Consider CDN edge caching and server-side optimizations.',
      }),
    );
  }

  if (totalMs > 4000) {
    findings.push(
      finding({
        id: 'slow-total-load',
        category: 'Page Load',
        title: `Slow HTML download (${formatMs(totalMs)})`,
        description: 'The full HTML document took over 4 seconds to download, delaying everything else on the page.',
        severity: 'high',
        evidence: `Total document fetch: ${formatMs(totalMs)}, size: ${formatBytes(htmlBytes)}`,
        remediation: 'Reduce HTML size, enable compression, and use a CDN closer to your users.',
      }),
    );
  } else if (totalMs > 2500) {
    findings.push(
      finding({
        id: 'moderate-total-load',
        category: 'Page Load',
        title: `HTML download slower than ideal (${formatMs(totalMs)})`,
        description: 'Document download time exceeds 2.5 seconds.',
        severity: 'medium',
        evidence: `Total document fetch: ${formatMs(totalMs)}`,
        remediation: 'Enable Brotli/gzip compression and reduce server response time.',
      }),
    );
  }

  if (htmlBytes > 800 * 1024) {
    findings.push(
      finding({
        id: 'huge-html',
        category: 'Page Weight',
        title: `Very large HTML document (${formatBytes(htmlBytes)})`,
        description: 'Oversized HTML slows parsing and delays First Contentful Paint.',
        severity: 'high',
        evidence: `HTML size: ${formatBytes(htmlBytes)} (aim for under 100KB)`,
        remediation: 'Remove inline data blobs, split pages, and avoid embedding large JSON in HTML.',
      }),
    );
  } else if (htmlBytes > 200 * 1024) {
    findings.push(
      finding({
        id: 'large-html',
        category: 'Page Weight',
        title: `Large HTML document (${formatBytes(htmlBytes)})`,
        description: 'HTML exceeds 200KB which can slow down parsing on mobile devices.',
        severity: 'medium',
        evidence: `HTML size: ${formatBytes(htmlBytes)}`,
        remediation: 'Trim unused markup, defer non-critical content, and paginate large views.',
      }),
    );
  }

  if (htmlUncompressed) {
    findings.push(
      finding({
        id: 'no-compression',
        category: 'Compression',
        title: 'HTML response is not compressed',
        description: 'gzip or Brotli compression dramatically reduces transfer size and load time.',
        severity: 'high',
        evidence: `Requested with Accept-Encoding: ${ACCEPT_ENCODING}. The response has no Content-Encoding header.`,
        remediation:
          'Enable Brotli (br) and gzip on your web server or CDN. Brotli typically saves 15–25% more than gzip.',
      }),
    );
  }

  if (!cacheControl) {
    findings.push(
      finding({
        id: 'no-cache-control',
        category: 'Caching',
        title: 'No Cache-Control header on HTML',
        description:
          'Without caching headers, repeat visitors re-download the full document every time. Dynamic pages may need short TTLs; static pages benefit from longer cache.',
        severity: 'low',
        evidence: 'Cache-Control header is absent on the main document.',
        remediation:
          'Set appropriate Cache-Control (e.g. max-age=3600 for semi-static pages). Use CDN cache rules for static HTML where possible.',
      }),
    );
  } else if (/no-store|no-cache/i.test(cacheControl) && !/max-age=[1-9]/i.test(cacheControl)) {
    findings.push(
      finding({
        id: 'no-cache-html',
        category: 'Caching',
        title: 'HTML explicitly prevents caching',
        description:
          'no-cache/no-store on HTML is correct for personalized content but hurts performance for public pages.',
        severity: 'info',
        evidence: `Cache-Control: ${cacheControl}`,
        remediation: 'If the page is public and identical for all users, allow short-term caching at CDN or browser.',
      }),
    );
  }

  if (redirectCount > 2) {
    findings.push(
      finding({
        id: 'many-redirects',
        category: 'Redirects',
        title: `${redirectCount} redirects before final page`,
        description: 'Each redirect adds a full round-trip. Chains above 2 noticeably increase load time.',
        severity: 'medium',
        evidence: `${redirectCount} HTTP redirect(s) detected before the final document.`,
        remediation: 'Link directly to the final HTTPS URL. Eliminate www/non-www and HTTP→HTTPS chains.',
      }),
    );
  } else if (redirectCount > 0) {
    findings.push(
      finding({
        id: 'redirect-chain',
        category: 'Redirects',
        title: `${redirectCount} redirect(s) detected`,
        description: 'Redirects add latency. One redirect (e.g. HTTP to HTTPS) is common; more should be avoided.',
        severity: 'low',
        evidence: `${redirectCount} redirect(s) before final response.`,
        remediation: 'Minimize redirect hops in marketing links and server config.',
      }),
    );
  }

  return findings;
}

function analyzeHtmlAssets(assets: HtmlAssets): Finding[] {
  const findings: Finding[] = [];

  if (assets.blockingHeadScripts > 0) {
    findings.push(
      finding({
        id: 'render-blocking-scripts',
        category: 'Render Blocking',
        title: `${assets.blockingHeadScripts} render-blocking script(s) in <head>`,
        description:
          'Script files in the document head without defer or async stop HTML parsing while they download, and delay First Contentful Paint.',
        severity: assets.blockingHeadScripts >= 3 ? 'high' : 'medium',
        evidence: `${assets.blockingHeadScripts} <script src> tag(s) in <head> without defer/async:\n${assets.blockingScriptUrls.map(shortUrl).join('\n')}`,
        remediation:
          'Add defer to non-critical scripts, move scripts before </body>, or use async for independent scripts.',
      }),
    );
  }

  if (assets.blockingStylesheetCount > 6) {
    findings.push(
      finding({
        id: 'many-stylesheets',
        category: 'Render Blocking',
        title: `${assets.blockingStylesheetCount} render-blocking stylesheets`,
        description: 'Each stylesheet in the head blocks rendering until downloaded and parsed.',
        severity: assets.blockingStylesheetCount > 10 ? 'high' : 'medium',
        evidence: `${assets.blockingStylesheetCount} <link rel="stylesheet"> tags found, not counting print-only ones.`,
        remediation: 'Combine CSS files, inline critical CSS, and load non-critical styles asynchronously.',
      }),
    );
  }

  if (assets.externalScriptCount > 20) {
    findings.push(
      finding({
        id: 'too-many-scripts',
        category: 'Resource Count',
        title: `${assets.externalScriptCount} external JavaScript files`,
        description: 'Many separate script requests increase connection overhead and main-thread work.',
        severity: 'high',
        evidence: `${assets.externalScriptCount} external scripts referenced in HTML.`,
        remediation: 'Bundle JavaScript, remove unused libraries, and defer third-party scripts.',
      }),
    );
  } else if (assets.externalScriptCount > 12) {
    findings.push(
      finding({
        id: 'many-scripts',
        category: 'Resource Count',
        title: `${assets.externalScriptCount} external scripts`,
        description: 'High script count can slow down interactive time on mobile networks.',
        severity: 'medium',
        evidence: `${assets.externalScriptCount} external scripts.`,
        remediation: 'Audit third-party scripts and bundle application code.',
      }),
    );
  }

  if (assets.imageCount > 0 && assets.imgWithoutLazy > assets.imageCount * 0.5) {
    findings.push(
      finding({
        id: 'images-no-lazy',
        category: 'Images',
        title: `${assets.imgWithoutLazy} image(s) without lazy loading`,
        description: 'Images below the fold should use loading="lazy" so they do not compete with critical content.',
        severity: assets.imgWithoutLazy > 10 ? 'medium' : 'low',
        evidence: `${assets.imgWithoutLazy} of ${assets.imageCount} <img> tags lack loading="lazy".`,
        remediation: 'Add loading="lazy" to below-the-fold images. Keep eager loading only for hero/LCP images.',
      }),
    );
  }

  if (assets.imgWithoutDims > 3) {
    findings.push(
      finding({
        id: 'images-no-dimensions',
        category: 'Images',
        title: `${assets.imgWithoutDims} image(s) without width/height`,
        description:
          "Images with no size in the HTML can shift the layout (CLS) while they load, unless CSS already reserves their space. This scan can't read your CSS, so this doesn't lower your score.",
        severity: 'info',
        evidence: `${assets.imgWithoutDims} images missing explicit width and height attributes.`,
        remediation: 'Set width and height on <img> tags or use aspect-ratio in CSS.',
      }),
    );
  }

  if (assets.inlineScriptBytes > 80 * 1024) {
    findings.push(
      finding({
        id: 'large-inline-js',
        category: 'Page Weight',
        title: `Large inline JavaScript (${formatBytes(assets.inlineScriptBytes)})`,
        description: 'Big inline scripts increase HTML size and cannot be cached separately.',
        severity: 'medium',
        evidence: `Inline script blocks total ~${formatBytes(assets.inlineScriptBytes)}.`,
        remediation: 'Move large scripts to external cached files with defer.',
      }),
    );
  }

  if (assets.inlineStyleBytes > 50 * 1024) {
    findings.push(
      finding({
        id: 'large-inline-css',
        category: 'Page Weight',
        title: `Large inline CSS (${formatBytes(assets.inlineStyleBytes)})`,
        description: 'Large <style> blocks bloat HTML and block first render.',
        severity: 'low',
        evidence: `Inline styles total ~${formatBytes(assets.inlineStyleBytes)}.`,
        remediation: 'Extract to external stylesheet; keep only critical CSS inline.',
      }),
    );
  }

  if (assets.thirdPartyHosts.length > 8) {
    findings.push(
      finding({
        id: 'many-third-party',
        category: 'Third Party',
        title: `${assets.thirdPartyHosts.length} third-party host(s)`,
        description: 'Each third-party domain requires DNS lookup, TLS handshake, and download — adding latency.',
        severity: 'medium',
        evidence: `Third-party domains: ${assets.thirdPartyHosts.slice(0, 5).join(', ')}${assets.thirdPartyHosts.length > 5 ? '…' : ''}`,
        remediation:
          'Load analytics and widgets after page load, use tag manager sparingly, self-host fonts where possible.',
      }),
    );
  }

  if (assets.thirdPartyHosts.length >= 3 && assets.preconnectCount === 0) {
    findings.push(
      finding({
        id: 'no-preconnect',
        category: 'Resource Hints',
        title: 'No preconnect hints for third-party origins',
        description: 'preconnect/dns-prefetch lets the browser establish connections to third-party hosts earlier.',
        severity: 'info',
        evidence: `${assets.thirdPartyHosts.length} third-party hosts but no rel="preconnect" links found.`,
        remediation:
          'Add <link rel="preconnect" href="https://fonts.googleapis.com"> (and similar) for critical third parties.',
      }),
    );
  }

  return findings;
}

function analyzeResourceProbes(probes: ResourceProbe[]): Finding[] {
  const findings: Finding[] = [];
  const slow = probes.filter((p) => p.ok && (p.totalMs ?? 0) > 1500);
  const uncached = probes.filter((p) => p.ok && !p.cacheControl && (p.bytes ?? 0) > 50 * 1024);
  const large = probes.filter((p) => p.ok && (p.bytes ?? 0) > 500 * 1024);
  const uncompressed = probes.filter((p) => p.uncompressed);

  for (const p of slow.slice(0, 3)) {
    findings.push(
      finding({
        id: `slow-resource-${hashUrl(p.url)}`,
        category: 'Critical Resources',
        title: `Slow resource: ${shortUrl(p.url)}`,
        description: 'This asset took over 1.5s to download, which may block rendering or interactivity.',
        severity: (p.totalMs ?? 0) > 3000 ? 'high' : 'medium',
        evidence: `${shortUrl(p.url)}\nLoad time: ${formatMs(p.totalMs ?? 0)} · Size: ${formatBytes(p.bytes ?? 0)}`,
        remediation: 'Optimize, compress, or host this file on a CDN. Consider deferring if non-critical.',
      }),
    );
  }

  const biggest = large[0];
  if (biggest) {
    findings.push(
      finding({
        id: 'large-resource',
        category: 'Page Weight',
        title: `Large asset detected (${formatBytes(biggest.bytes ?? 0)})`,
        description: 'Very large individual files slow down the critical rendering path.',
        severity: 'high',
        evidence: `${shortUrl(biggest.url)} — ${formatBytes(biggest.bytes ?? 0)}`,
        remediation: 'Compress images (WebP/AVIF), minify JS/CSS, and split large bundles.',
      }),
    );
  }

  if (uncompressed.length >= 2) {
    findings.push(
      finding({
        id: 'uncompressed-assets',
        category: 'Compression',
        title: `${uncompressed.length} large assets without compression`,
        description: 'CSS/JS files over 20KB should be served with gzip or Brotli.',
        severity: 'medium',
        evidence: uncompressed.map((p) => shortUrl(p.url)).join('\n'),
        remediation: 'Enable compression on the server or CDN for all text-based assets.',
      }),
    );
  }

  if (uncached.length >= 2) {
    findings.push(
      finding({
        id: 'static-no-cache',
        category: 'Caching',
        title: 'Static assets missing cache headers',
        description: 'Long-cache headers on JS/CSS/images let repeat visitors load instantly from disk cache.',
        severity: 'low',
        evidence: uncached
          .slice(0, 3)
          .map((p) => shortUrl(p.url))
          .join('\n'),
        remediation: 'Set Cache-Control: public, max-age=31536000, immutable for versioned static files.',
      }),
    );
  }

  return findings;
}

function hashUrl(url: string): number {
  let h = 0;
  for (let i = 0; i < url.length; i++) h = (h + url.charCodeAt(i)) % 10000;
  return h;
}

function shortUrl(url: string): string {
  try {
    const u = new URL(url);
    const path = u.pathname.length > 40 ? u.pathname.slice(0, 37) + '…' : u.pathname;
    return u.hostname + path;
  } catch {
    return url.slice(0, 50);
  }
}

/**
 * Scans one page for speed: time to first byte, HTML download time and size, compression, caching, redirect chain,
 * render-blocking scripts and stylesheets, images, third-party hosts, and a sample of its CSS and JS files. Timings
 * are measured from where the scan runs, so they include your own network.
 *
 * @example
 * const result = await scanSpeed('https://example.com');
 * console.log(result.metrics.ttfb_ms, result.metrics.html_bytes);
 */
export async function scanSpeed(url: string | URL, options: ScanOptions = {}): Promise<SpeedScanResult> {
  const targetUrl = resolveScanTarget(url, options);
  const rt = createRuntime(options);
  const base = targetUrl.origin;
  const pageUrl = targetUrl.href;

  const doc = await fetchDocumentWithTiming(rt, pageUrl);

  const notThePage = notThePageMessage(doc.resp.status, doc.body);
  if (notThePage) throw new ScanError(notThePage, 'not-a-page');

  const finalUrl = doc.finalUrl || pageUrl;
  const assets = parseHtmlAssets(doc.body, finalUrl, rt.maxAssetProbes);
  // A cut-off body is at least as big as the cap, whatever the decoder made of its last bytes.
  const htmlBytes = Math.max(new TextEncoder().encode(doc.body).length, doc.truncated ? rt.maxBodyBytes : 0);
  const htmlEncoding = doc.resp.headers.get('content-encoding') || '';
  const htmlCompressed = ENCODED.test(htmlEncoding);
  const canJudgeCompression = compressionJudge(rt);

  const resourceUrls = [...new Set([...assets.stylesheetUrls, ...assets.externalScriptsUrls])];

  const [probeResults, htmlUncompressed] = await Promise.all([
    Promise.allSettled(resourceUrls.map((resourceUrl) => probeResource(rt, resourceUrl))),
    !htmlCompressed && canJudgeCompression(finalUrl),
  ]);
  const probes: ResourceProbe[] = await Promise.all(
    probeResults
      .flatMap((r) => (r.status === 'fulfilled' && r.value ? [r.value] : []))
      .map(async (probe) => ({
        ...probe,
        uncompressed:
          !!probe.ok && !probe.compressed && (probe.bytes ?? 0) > 20 * 1024 && (await canJudgeCompression(probe.url)),
      })),
  );

  const cacheControl = doc.resp.headers.get('cache-control') || '';

  const unique = uniqueFindings([
    ...analyzeMainDocument(
      doc.resp,
      htmlBytes,
      htmlUncompressed,
      { ttfbMs: doc.ttfbMs, totalMs: doc.totalMs },
      doc.redirectCount,
    ),
    ...analyzeHtmlAssets(assets),
    ...analyzeResourceProbes(probes),
    ...runExtendedSpeedChecks({ assets, body: doc.body, htmlBytes }),
    ...(doc.truncated ? [truncatedFinding(rt.maxBodyBytes)] : []),
  ]);

  const passed = complementPasses(SPEED_PASS_DEFS, unique, {
    assets,
    probes,
    htmlCompressed,
    htmlEncoding,
    redirectCount: doc.redirectCount,
    cacheControl,
  });

  return finalizeScan(unique, passed, 'speed', {
    target: base,
    metrics: {
      ttfb_ms: Math.round(doc.ttfbMs),
      total_load_ms: Math.round(doc.totalMs),
      html_bytes: htmlBytes,
      redirect_count: doc.redirectCount,
      script_count: assets.externalScriptCount,
      stylesheet_count: assets.stylesheetCount,
      image_count: assets.imageCount,
      third_party_hosts: assets.thirdPartyHosts.length,
      resources_probed: probes.length,
      checks_passed: passed.length,
      checks_failed: unique.length,
    },
  });
}
