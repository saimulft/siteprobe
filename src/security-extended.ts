import { issue, type PassDef } from './results.ts';
import type { Finding } from './types.ts';

/** What the extra security checks and the pass definitions read. */
export interface SecurityContext {
  headers: Headers;
  body: string;
  base: string;
  protocol: string;
  hasCookies: boolean;
  ownZone: boolean;
  /** False when the probes were switched off, so checks that need a probe can't claim a pass. */
  active: boolean;
}

function h(headers: Headers | undefined, name: string): string {
  return headers?.get(name) || '';
}

/** Cross-origin policy headers, and the checks that only need the page source. */
export function runExtendedSecurityChecks(ctx: Pick<SecurityContext, 'headers' | 'body' | 'protocol'>): Finding[] {
  const { headers, body, protocol } = ctx;
  const findings: Finding[] = [];
  if (!headers) return findings;

  const coop = h(headers, 'cross-origin-opener-policy');
  if (!coop) {
    findings.push(
      issue({
        id: 'missing-coop',
        category: 'HTTP Headers',
        title: 'Cross-Origin-Opener-Policy (COOP) missing',
        description:
          'COOP isolates your browsing context from cross-origin popups, reducing XS-Leaks and certain side-channel attacks.',
        severity: 'low',
        evidence: "Header 'Cross-Origin-Opener-Policy' is absent.",
        remediation: 'Add: Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if needed).',
        owasp: 'A02:2025',
      }),
    );
  }

  const corp = h(headers, 'cross-origin-resource-policy');
  if (!corp) {
    findings.push(
      issue({
        id: 'missing-corp',
        category: 'HTTP Headers',
        title: 'Cross-Origin-Resource-Policy (CORP) missing',
        description: 'CORP limits which sites can load your resources, reducing cross-origin data leaks.',
        severity: 'info',
        evidence: "Header 'Cross-Origin-Resource-Policy' is absent.",
        remediation: 'Add: Cross-Origin-Resource-Policy: same-origin or cross-origin as appropriate.',
        owasp: 'A02:2025',
      }),
    );
  }

  const coep = h(headers, 'cross-origin-embedder-policy');
  if (!coep) {
    findings.push(
      issue({
        id: 'missing-coep',
        category: 'HTTP Headers',
        title: 'Cross-Origin-Embedder-Policy (COEP) not set',
        description:
          'COEP is required for cross-origin isolation (SharedArrayBuffer, high-resolution timers). Optional for most marketing sites.',
        severity: 'info',
        evidence: "Header 'Cross-Origin-Embedder-Policy' is absent.",
        remediation: 'Only add COEP if you need cross-origin isolation; it affects third-party embeds.',
        owasp: 'A02:2025',
      }),
    );
  }

  if (body) {
    const blankTargets = [...body.matchAll(/<a\b[^>]+target=["']_blank["'][^>]*>/gi)];
    const missingNoopener = blankTargets.filter((m) => !/rel\s*=\s*["'][^"']*noopener/i.test(m[0]));
    if (missingNoopener.length > 0) {
      findings.push(
        issue({
          id: 'blank-without-noopener',
          category: 'Modern Web',
          title: `${missingNoopener.length} link(s) with target="_blank" missing rel="noopener"`,
          description:
            'Without noopener, the opened page can access window.opener and potentially redirect your page (tabnabbing).',
          severity: 'low',
          evidence: `Found ${missingNoopener.length} target="_blank" anchor(s) without rel="noopener noreferrer".`,
          remediation: 'Use: <a href="..." target="_blank" rel="noopener noreferrer">',
          owasp: 'A02:2025',
        }),
      );
    }

    const inlineHandlers = [...body.matchAll(/\s(on\w+)\s*=\s*["'][^"']+["']/gi)];
    if (inlineHandlers.length > 0) {
      const unique = [...new Set(inlineHandlers.map((m) => m[1]))].slice(0, 5);
      findings.push(
        issue({
          id: 'inline-event-handlers',
          category: 'Modern Web',
          title: `Inline event handlers detected (${inlineHandlers.length})`,
          description:
            'Inline handlers (onclick, onerror, etc.) conflict with strict CSP and increase XSS blast radius.',
          severity: 'medium',
          evidence: `Attributes found: ${unique.join(', ')}${inlineHandlers.length > 5 ? '…' : ''}`,
          remediation: 'Move handlers to external JS and use addEventListener. Enforce CSP without unsafe-inline.',
          owasp: 'A05:2025',
        }),
      );
    }

    if (/<meta[^>]+http-equiv=["']refresh["'][^>]+content=["']\s*\d+\s*;\s*url=/i.test(body)) {
      findings.push(
        issue({
          id: 'meta-refresh-redirect',
          category: 'Configuration',
          title: 'Meta refresh redirect detected',
          description: 'Meta refresh redirects are bad for SEO, accessibility, and can be abused in phishing.',
          severity: 'low',
          evidence: '<meta http-equiv="refresh" with URL redirect found.',
          remediation: 'Use HTTP 301/302 redirects instead of meta refresh.',
          owasp: 'A06:2025',
        }),
      );
    }

    if (protocol === 'https:') {
      const httpForms = [...body.matchAll(/<form[^>]+action=["']http:\/\//gi)];
      if (httpForms.length > 0) {
        findings.push(
          issue({
            id: 'insecure-form-action',
            category: 'Secure Transmission',
            title: 'Form submits to insecure HTTP URL',
            description: 'On an HTTPS page, forms posting to HTTP leak data in transit.',
            severity: 'high',
            evidence: `${httpForms.length} form action(s) use http:// on an HTTPS page.`,
            remediation: 'Change form actions to https:// or relative URLs.',
            owasp: 'A02:2025',
          }),
        );
      }
    }

    const emailCount = (body.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []).length;
    if (emailCount > 5) {
      findings.push(
        issue({
          id: 'emails-in-source',
          category: 'Information Leakage',
          title: 'Multiple email addresses in page source',
          description: 'Plaintext emails are harvested by spam bots when scraped from HTML.',
          severity: 'info',
          evidence: `Approximately ${emailCount} email-like strings in HTML.`,
          remediation: 'Use contact forms or obfuscate emails (not foolproof).',
          owasp: 'A05:2025',
        }),
      );
    }
  }

  return findings;
}

const hasHeader = (name: string) => (c: SecurityContext) => !!c.headers?.get(name);
// Checks that need a probe say nothing when the probes are off.
const probed = (c: SecurityContext) => c.active;

export const SECURITY_PASS_DEFS: PassDef<SecurityContext>[] = [
  {
    id: 'pass-csp',
    category: 'HTTP Headers',
    title: 'Content-Security-Policy present',
    failIds: ['missing-csp', 'weak-csp'],
    when: hasHeader('content-security-policy'),
    evidence: (c) => {
      const v = c.headers.get('content-security-policy') || '';
      return v.length > 100 ? `CSP: ${v.slice(0, 100)}…` : `CSP: ${v}`;
    },
  },
  {
    id: 'pass-clickjacking',
    category: 'HTTP Headers',
    title: 'Clickjacking protection configured',
    failIds: ['missing-xfo'],
    when: (c) => {
      const csp = c.headers?.get('content-security-policy') || '';
      return !!c.headers?.get('x-frame-options') || csp.includes('frame-ancestors');
    },
  },
  {
    id: 'pass-hsts',
    category: 'Secure Transmission',
    title: 'HSTS enabled',
    failIds: ['missing-hsts', 'weak-hsts-maxage'],
    when: hasHeader('strict-transport-security'),
  },
  {
    id: 'pass-hsts-subdomains',
    category: 'Secure Transmission',
    title: 'HSTS includes subdomains',
    failIds: ['hsts-no-subdomains'],
    when: (c) => /includesubdomains/i.test(c.headers?.get('strict-transport-security') || ''),
  },
  {
    id: 'pass-xcto',
    category: 'HTTP Headers',
    title: 'X-Content-Type-Options set',
    failIds: ['missing-xcto'],
    when: hasHeader('x-content-type-options'),
  },
  {
    id: 'pass-referrer',
    category: 'HTTP Headers',
    title: 'Referrer-Policy configured',
    failIds: ['missing-referrer-policy'],
    when: hasHeader('referrer-policy'),
  },
  {
    id: 'pass-permissions',
    category: 'HTTP Headers',
    title: 'Permissions-Policy configured',
    failIds: ['missing-permissions-policy'],
    when: hasHeader('permissions-policy'),
  },
  {
    id: 'pass-coop',
    category: 'HTTP Headers',
    title: 'Cross-Origin-Opener-Policy set',
    failIds: ['missing-coop'],
    when: hasHeader('cross-origin-opener-policy'),
  },
  {
    id: 'pass-corp',
    category: 'HTTP Headers',
    title: 'Cross-Origin-Resource-Policy set',
    failIds: ['missing-corp'],
    when: hasHeader('cross-origin-resource-policy'),
  },
  {
    id: 'pass-https',
    category: 'SSL / HTTPS',
    title: 'HTTP redirects to HTTPS',
    failIds: ['no-https-redirect', 'http-redirect-not-https'],
    when: (c) => c.protocol === 'https:' && !c.ownZone,
  },
  {
    id: 'pass-mixed-content',
    category: 'Secure Transmission',
    title: 'No mixed HTTP content on HTTPS page',
    failIds: ['mixed-content'],
    when: (c) => c.protocol === 'https:' && c.body,
  },
  {
    id: 'pass-cors',
    category: 'CORS',
    title: 'No dangerous CORS misconfiguration detected',
    failIds: ['cors-wildcard-with-credentials', 'cors-origin-reflection', 'cors-wildcard'],
    when: probed,
  },
  {
    id: 'pass-trace',
    category: 'HTTP Methods',
    title: 'TRACE method not enabled',
    failIds: ['trace-enabled'],
    when: probed,
  },
  {
    id: 'pass-methods',
    category: 'HTTP Methods',
    title: 'PUT/DELETE not openly advertised',
    failIds: ['dangerous-methods'],
    when: probed,
  },
  {
    id: 'pass-sri',
    category: 'Subresource Integrity',
    title: 'External scripts/styles use SRI or none required',
    failIds: ['missing-sri'],
    when: (c) => !!c.body,
  },
  {
    id: 'pass-sensitive-files',
    category: 'Exposed Files',
    title: 'No common sensitive files exposed',
    failIf: (issues) => issues.some((f) => f.id.startsWith('exposed-')),
    when: probed,
  },
  {
    id: 'pass-admin-paths',
    category: 'Admin Exposure',
    title: 'No default admin panels publicly accessible',
    failIf: (issues) => issues.some((f) => f.id.startsWith('admin-exposed-')),
    when: probed,
  },
  {
    id: 'pass-error-leaks',
    category: 'Error Pages',
    title: 'Error pages do not leak stack traces',
    failIds: ['error-stack-trace', 'error-path-disclosure', 'error-version-disclosure'],
  },
  {
    id: 'pass-security-txt',
    category: 'Security Contact',
    title: 'security.txt available',
    failIds: ['missing-security-txt'],
  },
  {
    id: 'pass-open-redirect',
    category: 'Open Redirect',
    title: 'No trivial open redirect detected',
    failIds: ['open-redirect'],
    when: probed,
  },
  // Cloudflare rewrites Server to "cloudflare" on a Worker's fetch, whatever the site sends, so that says nothing.
  {
    id: 'pass-server-version',
    category: 'Information Leakage',
    title: 'Server header does not expose version',
    failIds: ['server-version-disclosure'],
    when: (c) => !/^cloudflare$/i.test(c.headers?.get('server') || ''),
  },
  {
    id: 'pass-powered-by',
    category: 'Information Leakage',
    title: 'X-Powered-By not disclosed',
    failIds: ['x-powered-by-disclosure'],
  },
  {
    id: 'pass-secrets',
    category: 'Secrets in Source',
    title: 'No obvious API keys or private keys in HTML',
    failIf: (issues) => issues.some((f) => f.id.startsWith('source-leak-')),
  },
  {
    id: 'pass-csrf',
    category: 'Forms',
    title: 'POST forms include CSRF protection signals',
    failIds: ['missing-csrf-token'],
  },
  {
    id: 'pass-blank-noopener',
    category: 'Modern Web',
    title: 'target="_blank" links use noopener',
    failIds: ['blank-without-noopener'],
    when: (c) => !!c.body,
  },
  {
    id: 'pass-inline-handlers',
    category: 'Modern Web',
    title: 'No inline JavaScript event handlers',
    failIds: ['inline-event-handlers'],
    when: (c) => !!c.body,
  },
  {
    id: 'pass-form-https',
    category: 'Forms',
    title: 'Forms do not post to HTTP on HTTPS pages',
    failIds: ['insecure-form-action'],
    when: (c) => c.protocol === 'https:',
  },
  {
    id: 'pass-cookies',
    category: 'Cookies',
    title: 'Set-Cookie flags look secure',
    failIf: (issues) => issues.some((f) => f.id.startsWith('cookie-no-')),
    when: (c) => c.hasCookies,
  },
  {
    id: 'pass-no-cookies',
    category: 'Cookies',
    title: 'No cookies set on homepage (nothing to misconfigure)',
    when: (c) => !c.hasCookies,
    evidence: 'No Set-Cookie headers on scanned response.',
  },
];
