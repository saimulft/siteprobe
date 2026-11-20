import { ScanError } from './errors.ts';
import {
  createRuntime,
  discard,
  isOwnZone,
  notThePageMessage,
  readBody,
  readStart,
  readText,
  resolveScanTarget,
  safeFetch,
  type Runtime,
} from './fetch.ts';
import { decodeEntities, readTags, visibleText, type Attrs, type Tag } from './html.ts';
import { complementPasses, finalizeScan, truncatedFinding, uniqueFindings } from './results.ts';
import { runExtendedSeoChecks, SEO_PASS_DEFS, type PageLink } from './seo-extended.ts';
import type { Finding, ScanOptions, SeoScanResult } from './types.ts';

function finding(partial: Omit<Finding, 'owasp'> & { owasp?: string | null }): Finding {
  return { owasp: null, ...partial };
}

const PAGE_TAGS = new Set([
  'html',
  'title',
  'meta',
  'link',
  'script',
  'img',
  'a',
  'main',
  'article',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
]);
const collapse = (text: string) => text.replace(/\s+/g, ' ').trim();
const cleanText = (text: string) => collapse(decodeEntities(text));
const hasRel = (attrs: Attrs, value: string) => (attrs.rel || '').toLowerCase().split(/\s+/).includes(value);

interface Heading {
  level: number;
  text: string;
}

interface Page {
  metas: Attrs[];
  linkTags: Attrs[];
  titles: string[];
  headings: Heading[];
  images: Attrs[];
  links: PageLink[];
  htmlAttrs: Attrs;
  hasJsonLd: boolean;
  hasMainLandmark: boolean;
  hasManifest: boolean;
  wordCount: number;
}

/** What the scan reads from a page, through the same tokenizer a browser uses (see html.ts). */
function readPage(html: string, pageUrl: string): Page {
  const tags = readTags(html, PAGE_TAGS);
  const named = (name: string) => tags.filter((tag) => tag.name === name);
  const headings = tags.filter((tag) => /^h[1-6]$/.test(tag.name));
  return {
    metas: named('meta').map((tag) => tag.attrs),
    linkTags: named('link').map((tag) => tag.attrs),
    titles: named('title')
      .filter((tag) => !tag.inSvg)
      .map((tag) => cleanText(html.slice(tag.end, tag.end + tag.textLength))),
    headings: headings.map((tag) => readHeading(html, tag)),
    images: named('img').map((tag) => tag.attrs),
    links: extractLinks(
      named('a').map((tag) => tag.attrs),
      pageUrl,
    ),
    htmlAttrs: named('html')[0]?.attrs || {},
    hasJsonLd: named('script').some((tag) => (tag.attrs.type || '').trim().toLowerCase() === 'application/ld+json'),
    hasMainLandmark: named('main').length > 0 || named('article').length > 0,
    hasManifest: named('link').some((tag) => hasRel(tag.attrs, 'manifest')),
    wordCount: countWords(visibleText(html)),
  };
}

/** The content of the first meta tag with this name or property, '' if it has none, and null if there is no such tag. */
function getMetaContent(page: Page, name: string): string | null {
  const matches = page.metas.filter((attrs) =>
    [attrs.name, attrs.property].some((value) => value?.toLowerCase() === name),
  );
  if (matches.length === 0) return null;
  return matches.map((attrs) => cleanText(attrs.content || '')).find(Boolean) || '';
}

function readHeading(html: string, tag: Tag): Heading {
  const rest = html.slice(tag.end, tag.end + 4000);
  const close = new RegExp(`</${tag.name}[\\s>]`, 'i').exec(rest);
  return {
    level: parseInt(tag.name[1] ?? '1', 10),
    text: collapse(visibleText(close ? rest.slice(0, close.index) : '')).slice(0, 80),
  };
}

function getCanonical(page: Page, pageUrl: string): string | null {
  const href = page.linkTags.find((attrs) => hasRel(attrs, 'canonical') && attrs.href)?.href;
  if (!href) return null;
  const value = decodeEntities(href).trim();
  try {
    return new URL(value, pageUrl).href;
  } catch {
    return value;
  }
}

/** www and subdomains are the same site: docs.example.com isn't an outside link from example.com. */
function isSameSite(host: string, otherHost: string): boolean {
  const a = host.replace(/^www\./, '');
  const b = otherHost.replace(/^www\./, '');
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

function extractLinks(anchors: Attrs[], pageUrl: string): PageLink[] {
  const page = new URL(pageUrl);
  const links: PageLink[] = [];
  for (const attrs of anchors) {
    const href = decodeEntities(attrs.href || '').trim();
    if (!href || href.startsWith('#')) continue;
    let url: URL;
    try {
      url = new URL(href, pageUrl);
    } catch {
      continue;
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') continue; // mailto:, tel: and javascript: aren't pages
    url.hash = '';
    links.push({
      href: url.href,
      internal: url.hostname === page.hostname,
      external: !isSameSite(url.hostname, page.hostname),
      nofollow: /\b(?:nofollow|sponsored|ugc)\b/i.test(attrs.rel || ''),
    });
  }
  return links;
}

// These scripts don't put spaces between words, so a long Japanese page looks like a few "words". About 2 characters each.
const UNSPACED_SCRIPTS =
  /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}]/gu;

function countWords(text: string): number {
  const unspaced = text.match(UNSPACED_SCRIPTS)?.length ?? 0;
  const spaced = text.replace(UNSPACED_SCRIPTS, ' ').split(/\s+/).filter(Boolean).length;
  return spaced + Math.ceil(unspaced / 2);
}

// Search results have room for about 60 Latin characters of title. Chinese, Japanese and Korean take twice the width each.
const WIDE_CHARACTERS =
  /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\u3000-\u303F\uFF01-\uFF60]/gu;
const displayLength = (text: string) => text.length + (text.match(WIDE_CHARACTERS)?.length ?? 0);

function analyzeTitleMeta(titles: string[], description: string | null, page: Page): Finding[] {
  const findings: Finding[] = [];

  if (titles.length === 0) {
    findings.push(
      finding({
        id: 'missing-title',
        category: 'On-Page SEO',
        title: 'Missing <title> tag',
        description: 'The page has no title element. Search engines use the title as the primary link text in results.',
        severity: 'critical',
        evidence: 'No <title> tag found in HTML.',
        remediation: 'Add a unique, descriptive <title> between 50–60 characters.',
      }),
    );
  } else if (titles.length > 1) {
    findings.push(
      finding({
        id: 'multiple-titles',
        category: 'On-Page SEO',
        title: `${titles.length} <title> tags found`,
        description: 'Multiple title tags confuse search engines about which title to display.',
        severity: 'high',
        evidence: `Titles found: ${titles.map((t) => `"${t.slice(0, 50)}"`).join(', ')}`,
        remediation: 'Keep exactly one <title> tag in the document <head>.',
      }),
    );
  } else {
    const title = titles[0] ?? '';
    if (!title) {
      findings.push(
        finding({
          id: 'empty-title',
          category: 'On-Page SEO',
          title: 'Empty <title> tag',
          severity: 'critical',
          evidence: '<title></title> is empty.',
          remediation: 'Add descriptive title text with your primary keyword.',
        }),
      );
    } else if (displayLength(title) < 30) {
      findings.push(
        finding({
          id: 'short-title',
          category: 'On-Page SEO',
          title: `Title too short (${title.length} characters)`,
          description: 'Short titles may underperform in search results and fail to convey page topic.',
          severity: 'medium',
          evidence: `Title: "${title}"`,
          remediation:
            'Aim for 50–60 characters (25–30 in Chinese, Japanese or Korean) including brand and primary keyword.',
        }),
      );
    } else if (displayLength(title) > 60) {
      findings.push(
        finding({
          id: 'long-title',
          category: 'On-Page SEO',
          title: `Title may be truncated (${title.length} characters)`,
          description: 'Google typically displays ~50–60 characters of the title in search results.',
          severity: 'low',
          evidence: `Title (${title.length} chars): "${title.slice(0, 70)}${title.length > 70 ? '…' : ''}"`,
          remediation:
            'Trim the title to ~60 characters (~30 in Chinese, Japanese or Korean) while keeping the most important keywords first.',
        }),
      );
    }
  }

  if (!description) {
    findings.push(
      finding({
        id: 'missing-meta-description',
        category: 'On-Page SEO',
        title: 'Missing meta description',
        description:
          'Meta descriptions influence click-through rate from search results even though they are not a direct ranking factor.',
        severity: 'high',
        evidence: 'No meta name="description" tag found.',
        remediation: 'Add <meta name="description" content="…"> with 150–160 characters summarizing the page.',
      }),
    );
  } else if (displayLength(description) < 70) {
    findings.push(
      finding({
        id: 'short-meta-description',
        category: 'On-Page SEO',
        title: `Meta description too short (${description.length} characters)`,
        severity: 'medium',
        evidence: `Description: "${description}"`,
        remediation:
          'Expand to 150–160 characters (75–80 in Chinese, Japanese or Korean) with a compelling summary and call to action.',
      }),
    );
  } else if (displayLength(description) > 160) {
    findings.push(
      finding({
        id: 'long-meta-description',
        category: 'On-Page SEO',
        title: `Meta description may be truncated (${description.length} characters)`,
        severity: 'low',
        evidence: `Description (${description.length} chars): "${description.slice(0, 100)}${description.length > 100 ? '…' : ''}"`,
        remediation: 'Keep meta descriptions under ~160 characters (~80 in Chinese, Japanese or Korean).',
      }),
    );
  }

  const keywords = getMetaContent(page, 'keywords');
  if (keywords) {
    findings.push(
      finding({
        id: 'meta-keywords-present',
        category: 'On-Page SEO',
        title: 'Legacy meta keywords tag present',
        description:
          'Google has ignored meta keywords for ranking since 2009. It can hint competitors at your target terms.',
        severity: 'info',
        evidence: `meta keywords: "${keywords.slice(0, 80)}${keywords.length > 80 ? '…' : ''}"`,
        remediation: 'Remove the meta keywords tag — it provides no SEO benefit.',
      }),
    );
  }

  return findings;
}

function analyzeHeadings(headings: Heading[]): Finding[] {
  const findings: Finding[] = [];
  const h1s = headings.filter((h) => h.level === 1);

  if (h1s.length === 0) {
    findings.push(
      finding({
        id: 'missing-h1',
        category: 'Headings',
        title: 'No H1 heading found',
        description: 'An H1 helps search engines understand the main topic of the page.',
        severity: 'high',
        evidence:
          'No <h1> in the HTML the server sends. A heading added later by JavaScript only counts once Google has rendered the page.',
        remediation: 'Add one clear H1 that describes the page content and includes your primary keyword.',
      }),
    );
  } else if (h1s.length > 1) {
    findings.push(
      finding({
        id: 'multiple-h1',
        category: 'Headings',
        title: `${h1s.length} H1 headings found`,
        description: 'Multiple H1s dilute topical focus. Best practice is one H1 per page.',
        severity: 'medium',
        evidence: h1s.map((h) => `"${h.text}"`).join(', '),
        remediation: 'Use a single H1 for the main headline; demote others to H2.',
      }),
    );
  }

  let prev = 0;
  const skips: string[] = [];
  for (const h of headings) {
    if (prev > 0 && h.level > prev + 1) {
      skips.push(`H${prev} → H${h.level} ("${h.text}")`);
    }
    prev = h.level;
  }
  if (skips.length > 0) {
    findings.push(
      finding({
        id: 'heading-skip',
        category: 'Headings',
        title: 'Heading hierarchy skips levels',
        description:
          'Skipping heading levels (e.g. H1 to H3) can confuse screen readers and obscure content structure.',
        severity: 'low',
        evidence: skips.slice(0, 3).join('\n'),
        remediation: 'Use sequential heading levels: H1 → H2 → H3 without skipping.',
      }),
    );
  }

  if (headings.length > 0 && headings.filter((h) => h.level === 2).length === 0 && h1s.length === 1) {
    findings.push(
      finding({
        id: 'no-h2',
        category: 'Headings',
        title: 'No H2 subheadings',
        description: 'H2s structure content for users and search engines. Long pages benefit from clear sections.',
        severity: 'info',
        evidence: 'H1 present but no H2 elements found.',
        remediation: 'Break content into sections with descriptive H2 headings.',
      }),
    );
  }

  return findings;
}

/** What X-Robots-Tag says to Google. It can name one crawler: "bingbot: noarchive" isn't about Google. */
function robotsHeaderDirectives(headers: Headers): string {
  const value = headers.get('x-robots-tag') || '';
  return value
    .split(',')
    .map((part) => part.trim())
    .filter((part) => {
      const crawler = /^([a-z][\w-]*):/i.exec(part)?.[1]?.toLowerCase();
      return !crawler || crawler === 'googlebot' || crawler === 'unavailable_after' || crawler.startsWith('max-');
    })
    .join(', ');
}

function analyzeIndexability(page: Page, pageUrl: string, headers: Headers, ownZone: boolean): Finding[] {
  const findings: Finding[] = [];
  const protocol = new URL(pageUrl).protocol;

  const directives = [
    { source: 'meta robots', value: getMetaContent(page, 'robots') ?? '' },
    { source: 'X-Robots-Tag header', value: robotsHeaderDirectives(headers) },
  ].filter(({ value }) => value);

  const noindex = directives.find(({ value }) => /\b(?:noindex|none)\b/i.test(value));
  if (noindex) {
    findings.push(
      finding({
        id: 'noindex',
        category: 'Indexability',
        title: 'Page blocked from indexing (noindex)',
        description: 'noindex tells search engines not to include this page in search results.',
        severity: 'critical',
        evidence: `${noindex.source}: "${noindex.value}"`,
        remediation: 'Remove noindex if this page should appear in search results.',
      }),
    );
  }
  const nofollow = directives.find(({ value }) => /\b(?:nofollow|none)\b/i.test(value));
  if (nofollow) {
    findings.push(
      finding({
        id: 'nofollow-meta',
        category: 'Indexability',
        title: `Page uses nofollow (${nofollow.source})`,
        description: 'nofollow on the page level can affect how link equity flows from this page.',
        severity: 'low',
        evidence: `${nofollow.source}: "${nofollow.value}"`,
        remediation: 'Use nofollow only when intentional; remove for normal content pages.',
      }),
    );
  }

  // A request from inside the target's own zone gets http:// answered with 200, whatever visitors get (see isOwnZone).
  if (protocol !== 'https:' && !ownZone) {
    findings.push(
      finding({
        id: 'not-https',
        category: 'Indexability',
        title: 'Page not served over HTTPS',
        description: 'HTTPS is a ranking signal and required for secure browsing indicators in Chrome.',
        severity: 'high',
        evidence: `Page URL uses ${protocol}`,
        remediation: 'Redirect all HTTP traffic to HTTPS and update internal links.',
      }),
    );
  }

  const canonical = getCanonical(page, pageUrl);
  if (!canonical) {
    findings.push(
      finding({
        id: 'missing-canonical',
        category: 'Links & Canonical',
        title: 'Missing canonical URL',
        description:
          'Canonical tags prevent duplicate-content issues when the same page is reachable via multiple URLs.',
        severity: 'medium',
        evidence: 'No <link rel="canonical"> found.',
        remediation: `Add <link rel="canonical" href="${pageUrl}"> pointing to the preferred URL.`,
      }),
    );
  } else {
    try {
      const canon = new URL(canonical);
      const scanned = new URL(pageUrl);
      if (
        canon.hostname !== scanned.hostname ||
        canon.pathname.replace(/\/$/, '') !== scanned.pathname.replace(/\/$/, '')
      ) {
        findings.push(
          finding({
            id: 'canonical-mismatch',
            category: 'Links & Canonical',
            title: 'Canonical URL differs from scanned URL',
            description: 'Search engines will index the canonical URL, not necessarily the URL you scanned.',
            severity: 'info',
            evidence: `Scanned: ${pageUrl}\nCanonical: ${canonical}`,
            remediation: 'Ensure canonical points to the URL you want indexed.',
          }),
        );
      }
    } catch {
      /* skip */
    }
  }

  return findings;
}

function analyzeSocial(page: Page): Finding[] {
  const findings: Finding[] = [];
  const ogTitle = getMetaContent(page, 'og:title');
  const ogDesc = getMetaContent(page, 'og:description');
  const ogImage = getMetaContent(page, 'og:image');
  const ogUrl = getMetaContent(page, 'og:url');
  const twitterCard = getMetaContent(page, 'twitter:card');
  const twitterTitle = getMetaContent(page, 'twitter:title');
  const twitterImage = getMetaContent(page, 'twitter:image');

  const missingOg: string[] = [];
  if (!ogTitle) missingOg.push('og:title');
  if (!ogDesc) missingOg.push('og:description');
  if (!ogImage) missingOg.push('og:image');

  if (missingOg.length >= 2) {
    findings.push(
      finding({
        id: 'incomplete-open-graph',
        category: 'Social SEO',
        title: 'Incomplete Open Graph tags',
        description: 'Open Graph controls how your page appears when shared on Facebook, LinkedIn, Slack, etc.',
        severity: 'medium',
        evidence: `Missing: ${missingOg.join(', ')}`,
        remediation: 'Add og:title, og:description, og:image, and og:url meta tags.',
      }),
    );
  } else if (missingOg.length === 1) {
    findings.push(
      finding({
        id: 'partial-open-graph',
        category: 'Social SEO',
        title: `Missing Open Graph: ${missingOg[0]}`,
        severity: 'low',
        evidence: `Missing ${missingOg[0]}. Present: og:title=${!!ogTitle}, og:description=${!!ogDesc}, og:image=${!!ogImage}`,
        remediation: `Add meta property="${missingOg[0]}" content="…".`,
      }),
    );
  }

  if (!twitterCard && !twitterTitle) {
    findings.push(
      finding({
        id: 'no-twitter-cards',
        category: 'Social SEO',
        title: 'No Twitter Card meta tags',
        description: 'Twitter/X uses twitter:card tags for rich link previews.',
        severity: 'info',
        evidence: 'No twitter:card or twitter:title found.',
        remediation: 'Add twitter:card (summary_large_image), twitter:title, and twitter:image.',
      }),
    );
  } else if (twitterCard && !twitterImage && !ogImage) {
    findings.push(
      finding({
        id: 'twitter-no-image',
        category: 'Social SEO',
        title: 'Twitter Card without image',
        severity: 'low',
        evidence: `twitter:card="${twitterCard}" but no twitter:image or og:image.`,
        remediation: 'Add twitter:image with a 1200×630px image URL.',
      }),
    );
  }

  if (!ogUrl) {
    findings.push(
      finding({
        id: 'missing-og-url',
        category: 'Social SEO',
        title: 'Missing og:url',
        severity: 'info',
        evidence: 'og:url not set.',
        remediation: 'Set og:url to the canonical page URL.',
      }),
    );
  }

  return findings;
}

// alt with no value counts as empty. Frameworks fill in :alt, [alt] or data-alt once the page runs.
const hasAlt = (attrs: Attrs) => Object.keys(attrs).some((name) => /(?:^|[:\-[.])alt\]?$/.test(name));

function analyzeImages(page: Page): Finding[] {
  const findings: Finding[] = [];
  const imgs = page.images;
  const missingAlt = imgs.filter((attrs) => !hasAlt(attrs));
  const emptyAlt = imgs.filter((attrs) => 'alt' in attrs && !(attrs.alt ?? '').trim());

  if (imgs.length > 0 && missingAlt.length > 0) {
    findings.push(
      finding({
        id: 'images-missing-alt',
        category: 'Images',
        title: `${missingAlt.length} image(s) missing alt attribute`,
        description: 'Alt text improves image search visibility and accessibility.',
        severity: missingAlt.length > 5 ? 'high' : 'medium',
        evidence: `${missingAlt.length} of ${imgs.length} <img> tags have no alt attribute.`,
        remediation: 'Add descriptive alt text to all meaningful images. Use alt="" for decorative images only.',
      }),
    );
  }

  if (emptyAlt.length > 3 && emptyAlt.length === imgs.length) {
    findings.push(
      finding({
        id: 'images-empty-alt',
        category: 'Images',
        title: 'All images use empty alt text',
        severity: 'low',
        evidence: `${emptyAlt.length} images with alt="".`,
        remediation: 'Add descriptive alt to content images; keep alt="" only for decorative ones.',
      }),
    );
  }

  return findings;
}

function analyzeTechnical(page: Page, contentType: string): Finding[] {
  const findings: Finding[] = [];
  const { htmlAttrs } = page;

  if (!htmlAttrs.lang && !htmlAttrs['xml:lang']) {
    findings.push(
      finding({
        id: 'missing-html-lang',
        category: 'Technical SEO',
        title: 'Missing lang attribute on <html>',
        description: 'The lang attribute helps search engines determine page language for regional results.',
        severity: 'medium',
        evidence: '<html> tag has no lang attribute.',
        remediation: 'Add lang="en" (or appropriate ISO code) to the <html> element.',
      }),
    );
  }

  // The Content-Type header counts too, and wins over the meta tag.
  const hasCharset =
    /charset=/i.test(contentType) ||
    page.metas.some((attrs) => 'charset' in attrs || /charset=/i.test(attrs.content || ''));
  if (!hasCharset) {
    findings.push(
      finding({
        id: 'missing-charset',
        category: 'Technical SEO',
        title: 'Missing charset declaration',
        severity: 'low',
        evidence: 'No charset in the Content-Type header and no <meta charset="utf-8"> in <head>.',
        remediation: 'Add <meta charset="utf-8"> as the first element in <head>.',
      }),
    );
  }

  if (getMetaContent(page, 'viewport') === null) {
    findings.push(
      finding({
        id: 'missing-viewport',
        category: 'Mobile SEO',
        title: 'Missing viewport meta tag',
        description:
          'Without a viewport tag, mobile browsers render desktop width and Google may flag mobile usability issues.',
        severity: 'high',
        evidence: 'No meta name="viewport" found.',
        remediation: 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
      }),
    );
  }

  if (!page.hasJsonLd) {
    findings.push(
      finding({
        id: 'no-structured-data',
        category: 'Structured Data',
        title: 'No JSON-LD structured data found',
        description: 'Schema.org markup enables rich results (FAQ, product, organization snippets) in Google.',
        severity: 'info',
        evidence: 'No <script type="application/ld+json"> blocks found.',
        remediation:
          'Add JSON-LD for Organization, WebSite, Article, or Product as appropriate. Validate at search.google.com/test/rich-results.',
      }),
    );
  }

  const hreflang = page.linkTags.filter((attrs) => hasRel(attrs, 'alternate') && attrs.hreflang);
  if (hreflang.length > 0) {
    findings.push(
      finding({
        id: 'hreflang-present',
        category: 'Technical SEO',
        title: `${hreflang.length} hreflang alternate link(s)`,
        severity: 'info',
        evidence: `${hreflang.length} hreflang declaration(s) found — good for multilingual sites.`,
        remediation: 'Ensure hreflang pairs are reciprocal and point to correct regional URLs.',
      }),
    );
  }

  return findings;
}

function analyzeContent(wordCount: number): Finding[] {
  const findings: Finding[] = [];
  if (wordCount < 150) {
    findings.push(
      finding({
        id: 'thin-content',
        category: 'Content',
        title: `Little text in the page's HTML (~${wordCount} words)`,
        description:
          'Search engines read the HTML first. Text that JavaScript adds later is only seen once Google renders the page, and most AI crawlers never run JavaScript.',
        severity: wordCount < 50 ? 'high' : 'medium',
        evidence: `Approximate word count in the HTML the server sends: ${wordCount} words.`,
        remediation:
          "Put the page's main text in the HTML, rendered on the server if JavaScript builds it now, and make sure it answers what people search for.",
      }),
    );
  }
  return findings;
}

// What robots.txt can answer with when it has no opinion. Anything else (403, 503, no answer) means we couldn't read it.
const NOT_FOUND = new Set([404, 410]);
const ROBOTS_LINE = /^[ \t\uFEFF]*(user-agent|allow|disallow|crawl-delay|sitemap)[ \t]*:[ \t]*([^#\r\n]*)/gim;

interface RobotsRule {
  allow: boolean;
  path: string;
}

/** Reads robots.txt as Google does: the Googlebot group if there is one, otherwise the * group. */
function parseRobots(body: string): { sitemaps: string[]; agent: string; rules: RobotsRule[] } {
  const groups = new Map<string, RobotsRule[]>();
  const sitemaps: string[] = [];
  let agents: string[] = [];
  let inAgentLines = false;

  for (const [, rawKey = '', rawValue = ''] of body.matchAll(ROBOTS_LINE)) {
    const key = rawKey.toLowerCase();
    const value = rawValue.trim();
    if (key === 'sitemap') {
      sitemaps.push(value);
    } else if (key === 'user-agent') {
      if (!inAgentLines) agents = [];
      inAgentLines = true;
      agents.push(value.toLowerCase());
      if (!groups.has(value.toLowerCase())) groups.set(value.toLowerCase(), []);
    } else {
      inAgentLines = false;
      if (key !== 'crawl-delay' && value) {
        for (const agent of agents) groups.get(agent)?.push({ allow: key === 'allow', path: value });
      }
    }
  }

  const agent = groups.has('googlebot') ? 'googlebot' : '*';
  return { sitemaps, agent, rules: groups.get(agent) || [] };
}

/** The rule that decides a path: the longest match wins and Allow wins a tie. Null when no rule matches. */
function decidingRule(rules: RobotsRule[], path: string): RobotsRule | null {
  let best: RobotsRule | null = null;
  for (const rule of rules) {
    const anchored = rule.path.endsWith('$');
    const pattern = (anchored ? rule.path.slice(0, -1) : rule.path)
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*');
    if (!new RegExp(`^${pattern}${anchored ? '$' : ''}`).test(path)) continue;
    if (!best || rule.path.length > best.path.length || (rule.path.length === best.path.length && rule.allow))
      best = rule;
  }
  return best;
}

interface RobotsCheck {
  findings: Finding[];
  known: boolean;
  found: boolean;
  sitemaps: string[];
}

async function checkRobotsTxt(rt: Runtime, origin: string, pageUrl: string): Promise<RobotsCheck> {
  const findings: Finding[] = [];
  const resp = await safeFetch(rt, `${origin}/robots.txt`, {}, 5000);
  if (!resp || (resp.status !== 200 && !NOT_FOUND.has(resp.status))) {
    discard(resp);
    return { findings, known: false, found: false, sitemaps: [] };
  }

  const body =
    resp.status === 200
      ? await readText(resp, rt.maxBodyBytes).then(
          (r) => r.text,
          () => '',
        )
      : '';
  if (resp.status !== 200) discard(resp);

  // A site that answers every path with its homepage has no robots.txt either. An empty file is a valid one.
  const isWebPage = /<!doctype|<html\b/i.test(body.slice(0, 2048));
  if (resp.status !== 200 || isWebPage) {
    findings.push(
      finding({
        id: 'no-robots-txt',
        category: 'Indexability',
        title: 'robots.txt not found',
        description: 'robots.txt guides crawlers and can reference your sitemap.',
        severity: 'info',
        evidence: isWebPage
          ? 'GET /robots.txt returned a web page, not a robots file.'
          : `GET /robots.txt returned ${resp.status}`,
        remediation: 'Add /robots.txt with User-agent rules and Sitemap: directive.',
      }),
    );
    return { findings, known: true, found: false, sitemaps: [] };
  }

  const robots = parseRobots(body);
  const { pathname, search } = new URL(pageUrl);
  const rule = decidingRule(robots.rules, pathname + search);
  if (rule && !rule.allow) {
    findings.push(
      finding({
        id: 'robots-disallow-all',
        category: 'Indexability',
        title:
          rule.path === '/' && robots.agent === '*'
            ? 'robots.txt disallows all crawlers'
            : 'robots.txt blocks this page',
        description: "Search engines that follow robots.txt will not crawl this page, so it can't rank on its content.",
        severity: 'critical',
        evidence: `User-agent: ${robots.agent}\nDisallow: ${rule.path}`,
        remediation: 'Remove the rule unless this page should stay out of search results.',
      }),
    );
  }

  if (robots.sitemaps.length === 0) {
    findings.push(
      finding({
        id: 'robots-no-sitemap',
        category: 'Indexability',
        title: 'No sitemap URL in robots.txt',
        severity: 'low',
        evidence: 'robots.txt exists but has no Sitemap: directive.',
        remediation: 'Add Sitemap: https://yoursite.com/sitemap.xml to robots.txt.',
      }),
    );
  }

  return { findings, known: true, found: true, sitemaps: robots.sitemaps };
}

/** A sitemap is XML, a gzipped file or a plain list of URLs. A web page at that address isn't one. */
async function readSitemap(rt: Runtime, url: string): Promise<{ status?: number; found?: boolean }> {
  const resp = await safeFetch(rt, url, {}, 5000);
  if (resp?.status !== 200) {
    discard(resp);
    return { status: resp?.status };
  }
  if (/\.gz$/i.test(new URL(url).pathname)) {
    discard(resp);
    return { found: true };
  }
  const start = await readStart(resp);
  return {
    status: 200,
    found: /<(?:urlset|sitemapindex)\b/i.test(start) || /^\s*https?:\/\/\S+\s*(?:\n|$)/i.test(start),
  };
}

/** The address robots.txt names (many sites keep theirs elsewhere) and the default path. */
async function checkSitemap(
  rt: Runtime,
  origin: string,
  declared: string[],
): Promise<{ findings: Finding[]; found: boolean }> {
  const defaultUrl = `${origin}/sitemap.xml`;
  const urls = [...new Set([...declared.filter((url) => /^https?:\/\//i.test(url)).slice(0, 1), defaultUrl])];
  const answers = await Promise.all(urls.map((url) => readSitemap(rt, url)));

  if (answers.some((answer) => answer.found)) return { findings: [], found: true };
  // A 403, a 500 or no answer isn't "not found": some sites answer a scanner with a 500.
  if (answers.some((answer) => answer.status !== 200 && !NOT_FOUND.has(answer.status ?? 0))) {
    return { findings: [], found: false };
  }

  const notes = answers.map((answer, index) => {
    const name = urls[index] === defaultUrl ? '/sitemap.xml' : urls[index];
    return `GET ${name} returned ${answer.status === 200 ? "a page that isn't a sitemap" : answer.status}`;
  });
  return {
    found: false,
    findings: [
      finding({
        id: 'no-sitemap',
        category: 'Indexability',
        title: 'No sitemap found',
        severity: 'low',
        evidence: notes.join('\n'),
        remediation: 'Publish a sitemap at /sitemap.xml, list it in robots.txt and submit it in Google Search Console.',
      }),
    ],
  };
}

// Only these prove a link is broken. 403, 429, 503 or LinkedIn's 999 are a firewall turning the scanner away, and a
// timeout says the page is slow. Servers and firewalls refuse HEAD too, so GET decides.
const BROKEN_STATUS = new Set([404, 410, 500]);

async function probeBrokenLinks(rt: Runtime, links: PageLink[]): Promise<{ findings: Finding[]; okCount: number }> {
  const internal = [...new Set(links.filter((l) => l.internal).map((l) => l.href))].slice(0, rt.maxLinks);

  const answers = await Promise.all(
    internal.map(async (href) => {
      const head = await safeFetch(rt, href, { method: 'HEAD', redirect: 'follow' }, 5000);
      discard(head);
      if (!head || head.status < 400) return { href, status: head?.status ?? 0 };
      const get = await safeFetch(rt, href, { redirect: 'follow' }, 3000);
      discard(get);
      return { href, status: get?.status ?? 0 };
    }),
  );

  const broken = answers.filter((answer) => BROKEN_STATUS.has(answer.status));
  const findings =
    broken.length === 0
      ? []
      : [
          finding({
            id: 'broken-internal-links',
            category: 'Links',
            title: `${broken.length} broken internal link(s) sampled`,
            description: 'Broken links hurt user experience and waste crawl budget.',
            severity: 'medium',
            evidence: broken.map((b) => `${b.href} → HTTP ${b.status}`).join('\n'),
            remediation: 'Fix or remove broken links. Run a full crawl in Search Console for complete coverage.',
          }),
        ];

  return { findings, okCount: answers.filter((answer) => answer.status >= 200 && answer.status < 400).length };
}

/** Reads the page in its declared encoding: a Shift_JIS page decoded as UTF-8 is garbage. */
async function readHtml(
  resp: Response,
  contentType: string,
  maxBytes: number,
): Promise<{ html: string; truncated: boolean }> {
  const { bytes, truncated } = await readBody(resp, maxBytes);
  const utf8 = new TextDecoder().decode(bytes);
  const declared =
    /charset=["']?([\w-]+)/i.exec(contentType)?.[1] ||
    /<meta\b[^>]*charset=["']?([\w-]+)/i.exec(utf8.slice(0, 4096))?.[1];
  if (!declared || /^utf-?8$/i.test(declared)) return { html: utf8, truncated };
  try {
    return { html: new TextDecoder(declared).decode(bytes), truncated };
  } catch {
    return { html: utf8, truncated };
  }
}

/**
 * Scans one page for SEO: title and meta tags, headings, indexability, canonical URL, social tags, image alt text,
 * language and viewport, structured data, word count, robots.txt, sitemap and a sample of internal links. Unlike the
 * security scan, the whole URL is used, not just its origin.
 *
 * @example
 * const result = await scanSeo('https://example.com/pricing');
 * console.log(result.score, result.metrics.word_count);
 */
export async function scanSeo(url: string | URL, options: ScanOptions = {}): Promise<SeoScanResult> {
  const targetUrl = resolveScanTarget(url, options);
  const rt = createRuntime(options);
  const base = targetUrl.origin;
  const pageUrl = targetUrl.href;

  // What a browser or Googlebot asks for. Without it some sites answer 404, as an API would.
  const resp = await safeFetch(
    rt,
    pageUrl,
    { redirect: 'follow', headers: { Accept: 'text/html,application/xhtml+xml' } },
    15000,
  );
  if (!resp) {
    throw new ScanError('Could not fetch the URL. The site may be down or blocking automated requests.', 'unreachable');
  }

  const contentType = resp.headers.get('content-type') || '';
  if (resp.status < 400 && contentType && !/text\/html|application\/xhtml\+xml/i.test(contentType)) {
    discard(resp);
    throw new ScanError(
      `That URL is a file (${(contentType.split(';')[0] ?? '').trim()}), not a web page, so there is nothing to check.`,
      'not-a-page',
    );
  }

  const { html, truncated } = await readHtml(resp, contentType, rt.maxBodyBytes);
  const notThePage = notThePageMessage(resp.status, html);
  if (notThePage) throw new ScanError(notThePage, 'not-a-page');
  if (!html.trim())
    throw new ScanError('The site answered with an empty page, so there is nothing to check.', 'not-a-page');

  const finalUrl = resp.url || pageUrl;
  const ownZone = isOwnZone(targetUrl.hostname, rt.ownHost);
  // The rules for the page we read are on its own host: example.org and www.example.org can have different robots.txt files.
  const origin = new URL(finalUrl).origin;

  const page = readPage(html, finalUrl);
  const { titles, headings, links, wordCount } = page;
  const description = getMetaContent(page, 'description');

  const robotsCheck = checkRobotsTxt(rt, origin, finalUrl);
  const [robots, sitemap, linkCheck] = await Promise.all([
    robotsCheck,
    robotsCheck.then(({ sitemaps }) => checkSitemap(rt, origin, sitemaps)),
    probeBrokenLinks(rt, links),
  ]);

  const unique = uniqueFindings([
    ...analyzeTitleMeta(titles, description, page),
    ...analyzeHeadings(headings),
    ...analyzeIndexability(page, finalUrl, resp.headers, ownZone),
    ...analyzeSocial(page),
    ...analyzeImages(page),
    ...analyzeTechnical(page, contentType),
    ...analyzeContent(wordCount),
    ...robots.findings,
    ...sitemap.findings,
    ...linkCheck.findings,
    ...runExtendedSeoChecks({ getMeta: (name) => getMetaContent(page, name), page, links, wordCount }),
    ...(truncated ? [truncatedFinding(rt.maxBodyBytes)] : []),
  ]);

  const h1Count = headings.filter((h) => h.level === 1).length;
  const imageCount = page.images.length;

  const passed = complementPasses(SEO_PASS_DEFS, unique, {
    h1Count,
    h2Count: headings.filter((h) => h.level === 2).length,
    headingCount: headings.length,
    imageCount,
    descriptionCount: page.metas.filter((attrs) => attrs.name?.toLowerCase() === 'description').length,
    hasMainLandmark: page.hasMainLandmark,
    robotsKnown: robots.known,
    robotsFound: robots.found,
    sitemapFound: sitemap.found,
    linksOk: linkCheck.okCount,
    httpsKnown: finalUrl.startsWith('https:') || !ownZone,
  });

  return finalizeScan(unique, passed, 'seo', {
    target: base,
    metrics: {
      title_length: titles[0]?.length ?? 0,
      description_length: description?.length ?? 0,
      h1_count: h1Count,
      heading_count: headings.length,
      image_count: imageCount,
      internal_links: links.filter((l) => l.internal).length,
      external_links: links.filter((l) => l.external).length,
      word_count: wordCount,
      has_canonical: !!getCanonical(page, finalUrl),
      has_json_ld: page.hasJsonLd,
      has_og_tags: !!getMetaContent(page, 'og:title'),
      checks_passed: passed.length,
      checks_failed: unique.length,
    },
  });
}
