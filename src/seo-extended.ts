import { issue, type PassDef } from './results.ts';
import type { Attrs } from './html.ts';
import type { Finding } from './types.ts';

/** A link found on the page, resolved against the page URL. */
export interface PageLink {
  href: string;
  internal: boolean;
  external: boolean;
  nofollow: boolean;
}

/** What the page-reading step hands the extra SEO checks. */
export interface PageFacts {
  metas: Attrs[];
  hasManifest: boolean;
  hasMainLandmark: boolean;
}

export interface ExtendedSeoContext {
  getMeta: (name: string) => string | null;
  page: PageFacts;
  links: PageLink[];
  wordCount: number;
}

/** What the SEO pass definitions read. */
export interface SeoPassContext {
  h1Count: number;
  h2Count: number;
  headingCount: number;
  imageCount: number;
  descriptionCount: number;
  hasMainLandmark: boolean;
  robotsKnown: boolean;
  robotsFound: boolean;
  sitemapFound: boolean;
  linksOk: number;
  httpsKnown: boolean;
}

export function runExtendedSeoChecks(ctx: ExtendedSeoContext): Finding[] {
  const { getMeta, page, links, wordCount } = ctx;
  const findings: Finding[] = [];

  const descCount = page.metas.filter((attrs) => attrs.name?.toLowerCase() === 'description').length;
  if (descCount > 1) {
    findings.push(
      issue({
        id: 'duplicate-meta-description',
        category: 'On-Page SEO',
        title: 'Multiple meta description tags',
        description: 'Search engines may pick an arbitrary description when duplicates exist.',
        severity: 'medium',
        evidence: `${descCount} meta name="description" tags found.`,
        remediation: 'Keep exactly one meta description per page.',
      }),
    );
  }

  const followedOutside = new Set(links.filter((l) => l.external && !l.nofollow).map((l) => l.href));
  if (followedOutside.size > 15) {
    findings.push(
      issue({
        id: 'many-dofollow-external',
        category: 'Links',
        title: `${followedOutside.size} links to other sites without nofollow`,
        description: 'Normal links to other sites are fine. Only paid or user-generated ones need marking.',
        severity: 'info',
        evidence: `${followedOutside.size} different external links without rel="nofollow", "sponsored" or "ugc".`,
        remediation:
          'Add rel="sponsored" to paid links and rel="ugc" to links your users post. Leave the rest as they are.',
      }),
    );
  }

  if (getMeta('theme-color') === null) {
    findings.push(
      issue({
        id: 'missing-theme-color',
        category: 'Mobile SEO',
        title: 'theme-color meta missing',
        description: 'theme-color improves mobile browser chrome branding (minor UX signal).',
        severity: 'info',
        evidence: 'No <meta name="theme-color"> found.',
        remediation: 'Add <meta name="theme-color" content="#yourbrand">',
      }),
    );
  }

  if (!page.hasManifest) {
    findings.push(
      issue({
        id: 'no-web-manifest',
        category: 'Mobile SEO',
        title: 'No web app manifest linked',
        description: 'Optional PWA signal; not required for standard SEO.',
        severity: 'info',
        evidence: 'No <link rel="manifest"> in HTML.',
        remediation: 'Add a manifest if you want installable/PWA behavior.',
      }),
    );
  }

  if (getMeta('og:title') && !getMeta('og:locale')) {
    findings.push(
      issue({
        id: 'missing-og-locale',
        category: 'Social SEO',
        title: 'Open Graph locale not set',
        description: 'og:locale helps social platforms understand language/region.',
        severity: 'info',
        evidence: 'og:title present but og:locale missing.',
        remediation: 'Add <meta property="og:locale" content="en_US">',
      }),
    );
  }

  if (wordCount > 300 && !page.hasMainLandmark) {
    findings.push(
      issue({
        id: 'no-semantic-main',
        category: 'Technical SEO',
        title: 'No <main> or <article> landmark',
        description: 'Semantic HTML helps crawlers identify primary content.',
        severity: 'info',
        evidence: 'Substantial text content without <main> or <article> element.',
        remediation: 'Wrap primary content in <main> or <article>.',
      }),
    );
  }

  return findings;
}

export const SEO_PASS_DEFS: PassDef<SeoPassContext>[] = [
  {
    id: 'pass-title',
    category: 'On-Page SEO',
    title: 'Title tag present and valid',
    failIds: ['missing-title', 'multiple-titles', 'empty-title', 'short-title', 'long-title'],
  },
  {
    id: 'pass-meta-desc',
    category: 'On-Page SEO',
    title: 'Meta description configured',
    failIds: [
      'missing-meta-description',
      'short-meta-description',
      'long-meta-description',
      'duplicate-meta-description',
    ],
  },
  {
    id: 'pass-no-duplicate-desc',
    category: 'On-Page SEO',
    title: 'Single meta description tag',
    failIds: ['duplicate-meta-description'],
    when: (c) => c.descriptionCount === 1,
  },
  { id: 'pass-h1', category: 'Headings', title: 'Single H1 heading', failIds: ['missing-h1', 'multiple-h1'] },
  {
    id: 'pass-heading-structure',
    category: 'Headings',
    title: 'Heading hierarchy is logical',
    failIds: ['heading-skip'],
    when: (c) => c.headingCount > 0,
  },
  {
    id: 'pass-h2',
    category: 'Headings',
    title: 'Page has H2 subheadings',
    failIds: ['no-h2'],
    when: (c) => c.h2Count > 0,
  },
  {
    id: 'pass-indexable',
    category: 'Indexability',
    title: 'Page is indexable',
    failIds: ['noindex', 'robots-disallow-all'],
    when: (c) => c.robotsKnown,
  },
  {
    id: 'pass-https',
    category: 'Indexability',
    title: 'Served over HTTPS',
    failIds: ['not-https'],
    when: (c) => c.httpsKnown,
  },
  {
    id: 'pass-canonical',
    category: 'Links & Canonical',
    title: 'Canonical URL configured',
    failIds: ['missing-canonical', 'canonical-mismatch'],
  },
  {
    id: 'pass-open-graph',
    category: 'Social SEO',
    title: 'Open Graph tags complete',
    failIds: ['incomplete-open-graph', 'partial-open-graph'],
  },
  {
    id: 'pass-twitter',
    category: 'Social SEO',
    title: 'Twitter Card tags present',
    failIds: ['no-twitter-cards', 'twitter-no-image'],
  },
  { id: 'pass-og-url', category: 'Social SEO', title: 'og:url set', failIds: ['missing-og-url'] },
  {
    id: 'pass-image-alt',
    category: 'Images',
    title: 'Images have alt text',
    failIds: ['images-missing-alt', 'images-empty-alt'],
    when: (c) => c.imageCount > 0,
  },
  {
    id: 'pass-no-images',
    category: 'Images',
    title: 'No images to audit on page',
    when: (c) => c.imageCount === 0,
    evidence: 'No <img> tags in HTML.',
  },
  {
    id: 'pass-html-lang',
    category: 'Technical SEO',
    title: 'HTML lang attribute set',
    failIds: ['missing-html-lang'],
  },
  { id: 'pass-charset', category: 'Technical SEO', title: 'Charset declared', failIds: ['missing-charset'] },
  { id: 'pass-viewport', category: 'Mobile SEO', title: 'Viewport meta for mobile', failIds: ['missing-viewport'] },
  {
    id: 'pass-schema',
    category: 'Structured Data',
    title: 'JSON-LD structured data found',
    failIds: ['no-structured-data'],
  },
  { id: 'pass-content-depth', category: 'Content', title: 'Sufficient word count', failIds: ['thin-content'] },
  {
    id: 'pass-robots-txt',
    category: 'Indexability',
    title: 'robots.txt reachable',
    failIds: ['no-robots-txt', 'robots-disallow-all'],
    when: (c) => c.robotsFound,
  },
  {
    id: 'pass-robots-sitemap-line',
    category: 'Indexability',
    title: 'robots.txt references sitemap',
    failIds: ['robots-no-sitemap'],
    when: (c) => c.robotsFound,
  },
  {
    id: 'pass-sitemap',
    category: 'Indexability',
    title: 'Sitemap found',
    failIds: ['no-sitemap'],
    when: (c) => c.sitemapFound,
  },
  {
    id: 'pass-internal-links',
    category: 'Links',
    title: 'Sampled internal links respond OK',
    failIds: ['broken-internal-links'],
    when: (c) => c.linksOk > 0,
  },
  {
    id: 'pass-theme-color',
    category: 'Mobile SEO',
    title: 'theme-color meta present',
    failIds: ['missing-theme-color'],
  },
  {
    id: 'pass-semantic-html',
    category: 'Technical SEO',
    title: 'Semantic content landmarks used',
    failIds: ['no-semantic-main'],
    when: (c) => c.hasMainLandmark,
  },
];
