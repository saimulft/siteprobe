import { issue, type PassDef } from './results.ts';
import type { Finding } from './types.ts';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/** What the page parser found in the HTML. */
export interface HtmlAssets {
  externalScriptCount: number;
  stylesheetCount: number;
  blockingStylesheetCount: number;
  imageCount: number;
  blockingHeadScripts: number;
  blockingScriptUrls: string[];
  imgWithoutLazy: number;
  imgWithoutDims: number;
  inlineScriptBytes: number;
  inlineStyleBytes: number;
  preconnectCount: number;
  resourceHintCount: number;
  hasFavicon: boolean;
  fontSourceCount: number;
  blockingFontCount: number;
  thirdPartyHosts: string[];
  externalScripts: string[];
  stylesheetHrefs: string[];
  externalScriptsUrls: string[];
  stylesheetUrls: string[];
}

/** The outcome of downloading one CSS or JS file. */
export interface ResourceProbe {
  url: string;
  ok: boolean;
  status?: number;
  ttfbMs?: number;
  totalMs?: number;
  bytes?: number;
  compressed?: boolean;
  cacheControl?: string;
  error?: boolean;
  /** Large, not compressed, and the host is known not to compress on the way out. */
  uncompressed?: boolean;
}

/** What the speed pass definitions read. */
export interface SpeedPassContext {
  assets: HtmlAssets;
  probes: ResourceProbe[];
  htmlCompressed: boolean;
  htmlEncoding: string;
  redirectCount: number;
  cacheControl: string;
}

export function runExtendedSpeedChecks(ctx: { assets: HtmlAssets; body: string; htmlBytes: number }): Finding[] {
  const { assets, body, htmlBytes } = ctx;
  const findings: Finding[] = [];
  const html = body || '';

  if (assets.externalScriptCount >= 5 && assets.resourceHintCount === 0) {
    findings.push(
      issue({
        id: 'no-resource-hints',
        category: 'Resource Hints',
        title: 'No preload/prefetch hints for heavy script load',
        description: 'preload/modulepreload helps the browser fetch critical assets earlier.',
        severity: 'info',
        evidence: `${assets.externalScriptCount} external scripts but no rel="preload" or modulepreload links.`,
        remediation: 'Preload hero fonts, LCP image, and critical CSS/JS.',
      }),
    );
  }

  const modernImages = (html.match(/\.(webp|avif)\b/gi) || []).length;
  const legacyImages = (html.match(/\.(png|jpe?g|gif)\b/gi) || []).length;
  if (legacyImages > 3 && modernImages === 0) {
    findings.push(
      issue({
        id: 'no-modern-image-formats',
        category: 'Images',
        title: 'No WebP/AVIF image references in HTML',
        description: 'Modern formats reduce image bytes significantly versus JPEG/PNG alone.',
        severity: 'low',
        evidence: `~${legacyImages} traditional image extension(s) in markup, 0 webp/avif.`,
        remediation: 'Serve WebP/AVIF with fallbacks via <picture> or CDN auto-format.',
      }),
    );
  }

  if (assets.blockingFontCount > 0) {
    findings.push(
      issue({
        id: 'font-display-not-swap',
        category: 'Fonts',
        title: 'Web fonts may block text render (no font-display: swap)',
        description: 'Without font-display: swap, text can be invisible until fonts load (FOIT).',
        severity: 'low',
        evidence: `${assets.blockingFontCount} inline @font-face rule(s) or Google Fonts link(s) without font-display: swap.`,
        remediation: 'Add font-display: swap to @font-face or use Google Fonts display=swap.',
      }),
    );
  }

  if (!assets.hasFavicon) {
    findings.push(
      issue({
        id: 'missing-favicon',
        category: 'Assets',
        title: 'No favicon link detected',
        description: 'Minor UX/brand signal; browsers still request /favicon.ico by default.',
        severity: 'info',
        evidence: 'No rel="icon" or apple-touch-icon in HTML.',
        remediation: 'Add favicon and apple-touch-icon links in <head>.',
      }),
    );
  }

  if (htmlBytes > 600 * 1024) {
    findings.push(
      issue({
        id: 'heavy-page-markup',
        category: 'Page Weight',
        title: `Heavy initial markup (${formatBytes(htmlBytes)})`,
        description: 'Large HTML plus inline assets delay first byte processing and parsing.',
        severity: 'medium',
        evidence: `The HTML, with its inline JS/CSS, is over ${formatBytes(600 * 1024)}.`,
        remediation: 'Split bundles, lazy-load below-fold content, reduce inline bloat.',
      }),
    );
  }

  return findings;
}

export const SPEED_PASS_DEFS: PassDef<SpeedPassContext>[] = [
  {
    id: 'pass-ttfb',
    category: 'Server Response',
    title: 'TTFB within recommended range',
    failIds: ['slow-ttfb-critical', 'slow-ttfb', 'ttfb-warning'],
  },
  {
    id: 'pass-doc-load',
    category: 'Page Load',
    title: 'HTML download time acceptable',
    failIds: ['slow-total-load', 'moderate-total-load'],
  },
  {
    id: 'pass-html-size',
    category: 'Page Weight',
    title: 'HTML document size reasonable',
    failIds: ['huge-html', 'large-html', 'heavy-page-markup'],
  },
  {
    id: 'pass-compression',
    category: 'Compression',
    title: 'HTML response is compressed',
    failIds: ['no-compression'],
    when: (c) => c.htmlCompressed,
    evidence: (c) => `Content-Encoding: ${c.htmlEncoding}`,
  },
  {
    id: 'pass-html-cache',
    category: 'Caching',
    title: 'HTML caching headers present',
    failIds: ['no-cache-control'],
    when: (c) => !!c.cacheControl,
  },
  {
    id: 'pass-redirects',
    category: 'Redirects',
    title: 'Minimal redirect chain',
    failIds: ['many-redirects', 'redirect-chain'],
    when: (c) => c.redirectCount === 0,
    evidence: 'Final URL reached without redirects.',
  },
  {
    id: 'pass-few-redirects',
    category: 'Redirects',
    title: 'Acceptable redirect chain',
    failIds: ['many-redirects'],
    when: (c) => c.redirectCount > 0 && c.redirectCount <= 2,
    evidence: (c) => `${c.redirectCount} redirect(s) — within typical HTTP→HTTPS range.`,
  },
  {
    id: 'pass-render-scripts',
    category: 'Render Blocking',
    title: 'No render-blocking scripts in <head>',
    failIds: ['render-blocking-scripts'],
  },
  {
    id: 'pass-stylesheets',
    category: 'Render Blocking',
    title: 'Stylesheet count reasonable',
    failIds: ['many-stylesheets'],
  },
  {
    id: 'pass-script-count',
    category: 'Resource Count',
    title: 'External script count reasonable',
    failIds: ['too-many-scripts', 'many-scripts'],
  },
  {
    id: 'pass-lazy-images',
    category: 'Images',
    title: 'Images use lazy loading appropriately',
    failIds: ['images-no-lazy'],
    when: (c) => c.assets?.imageCount > 0,
  },
  {
    id: 'pass-image-dims',
    category: 'Images',
    title: 'Images have dimensions set',
    failIds: ['images-no-dimensions'],
  },
  {
    id: 'pass-inline-js',
    category: 'Page Weight',
    title: 'Inline JavaScript size acceptable',
    failIds: ['large-inline-js'],
  },
  {
    id: 'pass-inline-css',
    category: 'Page Weight',
    title: 'Inline CSS size acceptable',
    failIds: ['large-inline-css'],
  },
  {
    id: 'pass-third-party',
    category: 'Third Party',
    title: 'Third-party script footprint reasonable',
    failIds: ['many-third-party'],
  },
  {
    id: 'pass-preconnect',
    category: 'Resource Hints',
    title: 'Preconnect hints present for third parties',
    failIds: ['no-preconnect'],
    when: (c) => (c.assets?.thirdPartyHosts?.length || 0) >= 3,
  },
  {
    id: 'pass-no-preconnect-needed',
    category: 'Resource Hints',
    title: 'Few third parties — preconnect optional',
    when: (c) => (c.assets?.thirdPartyHosts?.length || 0) < 3,
    evidence: 'Minimal third-party script hosts.',
  },
  {
    id: 'pass-slow-resources',
    category: 'Critical Resources',
    title: 'Sampled CSS/JS assets load quickly',
    failIf: (issues) => issues.some((f) => f.id.startsWith('slow-resource-')),
    when: (c) => c.probes.some((p) => p.ok),
  },
  {
    id: 'pass-large-resource',
    category: 'Page Weight',
    title: 'No oversized individual assets in sample',
    failIds: ['large-resource'],
    when: (c) => c.probes.some((p) => p.ok),
  },
  {
    id: 'pass-asset-compression',
    category: 'Compression',
    title: 'Sampled assets use compression',
    failIds: ['uncompressed-assets'],
    when: (c) => c.probes.some((p) => p.compressed),
  },
  {
    id: 'pass-asset-cache',
    category: 'Caching',
    title: 'Sampled static assets have cache headers',
    failIds: ['static-no-cache'],
    when: (c) => c.probes.some((p) => p.ok),
  },
  {
    id: 'pass-modern-images',
    category: 'Images',
    title: 'Modern image formats referenced',
    failIds: ['no-modern-image-formats'],
  },
  {
    id: 'pass-font-display',
    category: 'Fonts',
    title: 'font-display strategy present',
    failIds: ['font-display-not-swap'],
    when: (c) => c.assets?.fontSourceCount > 0,
  },
  { id: 'pass-favicon', category: 'Assets', title: 'Favicon configured in HTML', failIds: ['missing-favicon'] },
  {
    id: 'pass-resource-hints',
    category: 'Resource Hints',
    title: 'Resource hints used for critical assets',
    failIds: ['no-resource-hints'],
  },
];
