import { ScanError } from './errors.ts';
import {
  createRuntime,
  discard,
  isOwnZone,
  notThePageMessage,
  readStart,
  readText,
  resolveScanTarget,
  safeFetch,
  type Runtime,
} from './fetch.ts';
import { readTags, visibleText, type Tag } from './html.ts';
import { complementPasses, finalizeScan, truncatedFinding, uniqueFindings } from './results.ts';
import { runExtendedSecurityChecks, SECURITY_PASS_DEFS } from './security-extended.ts';
import type { Finding, ScanOptions, SecurityScanResult } from './types.ts';

/** The Origin sent to see whether the server reflects whatever it is told. It is only ever a header value. */
const PROBE_ORIGIN = 'https://evil-attacker-test.com';

// ── 1. Security Headers ──────────────────────────────────────────────────────
function checkSecurityHeaders(headers: Headers, ownZone: boolean): Finding[] {
  const findings: Finding[] = [];
  const h = (n: string) => headers.get(n);

  const csp = h('content-security-policy');
  if (!csp) {
    findings.push({
      id: 'missing-csp',
      category: 'HTTP Headers',
      title: 'Content-Security-Policy header missing',
      description:
        'CSP restricts which resources (scripts, styles, iframes) can be loaded, protecting against XSS and data injection attacks.',
      severity: 'high',
      evidence: "Header 'Content-Security-Policy' is absent from the response.",
      remediation: "Add a Content-Security-Policy header. Minimum: Content-Security-Policy: default-src 'self'",
      owasp: 'A02:2025',
    });
  } else if (csp.includes('unsafe-inline') || csp.includes('unsafe-eval')) {
    findings.push({
      id: 'weak-csp',
      category: 'HTTP Headers',
      title: "Content-Security-Policy contains 'unsafe-inline' or 'unsafe-eval'",
      description:
        'These directives greatly weaken CSP protection by allowing inline scripts and dynamic code execution.',
      severity: 'medium',
      evidence: `Content-Security-Policy: ${csp.substring(0, 150)}`,
      remediation:
        "Remove 'unsafe-inline' and 'unsafe-eval'. Use nonces (nonce-{random}) or hashes for inline scripts instead.",
      owasp: 'A02:2025',
    });
  }

  const xfo = h('x-frame-options');
  const cspHasFrameAncestors = csp?.includes('frame-ancestors');
  if (!xfo && !cspHasFrameAncestors) {
    findings.push({
      id: 'missing-xfo',
      category: 'HTTP Headers',
      title: 'Clickjacking protection missing',
      description:
        'Without X-Frame-Options or a CSP frame-ancestors directive, attackers can embed your site in an invisible iframe to hijack user clicks.',
      severity: 'medium',
      evidence: "Neither 'X-Frame-Options' nor CSP 'frame-ancestors' directive found.",
      remediation: "Add: X-Frame-Options: SAMEORIGIN — or use CSP: Content-Security-Policy: frame-ancestors 'self'",
      owasp: 'A02:2025',
    });
  }

  const hsts = h('strict-transport-security');
  if (!hsts && !ownZone) {
    findings.push({
      id: 'missing-hsts',
      category: 'Secure Transmission',
      title: 'HSTS (HTTP Strict-Transport-Security) not configured',
      description:
        'HSTS forces browsers to always use HTTPS, preventing SSL-stripping attacks where a MITM downgrades your connection to HTTP.',
      severity: 'high',
      evidence: "Header 'Strict-Transport-Security' is absent.",
      remediation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      owasp: 'A02:2025',
    });
  } else if (hsts) {
    const match = hsts.match(/max-age=(\d+)/i);
    const maxAge = match ? parseInt(match[1] ?? '0', 10) : 0;
    if (maxAge > 0 && maxAge < 31536000) {
      findings.push({
        id: 'weak-hsts-maxage',
        category: 'Secure Transmission',
        title: `HSTS max-age too short (${maxAge}s — minimum recommended: 31536000s)`,
        description: 'Short HSTS max-age reduces the window of protection. OWASP recommends at least 1 year.',
        severity: 'medium',
        evidence: `Strict-Transport-Security: ${hsts}`,
        remediation: 'Increase to: Strict-Transport-Security: max-age=31536000; includeSubDomains',
        owasp: 'A02:2025',
      });
    }
    if (!hsts.toLowerCase().includes('includesubdomains')) {
      findings.push({
        id: 'hsts-no-subdomains',
        category: 'Secure Transmission',
        title: 'HSTS does not cover subdomains',
        description: 'Without includeSubDomains, attackers can perform SSL-stripping on your subdomains.',
        severity: 'low',
        evidence: `Strict-Transport-Security: ${hsts}`,
        remediation: 'Add includeSubDomains: Strict-Transport-Security: max-age=31536000; includeSubDomains',
        owasp: 'A02:2025',
      });
    }
  }

  if (!h('x-content-type-options')) {
    findings.push({
      id: 'missing-xcto',
      category: 'HTTP Headers',
      title: 'X-Content-Type-Options header missing',
      description:
        "Without 'nosniff', browsers may MIME-sniff responses and execute content as an unintended type, enabling certain XSS vectors.",
      severity: 'low',
      evidence: "Header 'X-Content-Type-Options' is absent.",
      remediation: 'Add: X-Content-Type-Options: nosniff',
      owasp: 'A02:2025',
    });
  }

  if (!h('referrer-policy')) {
    findings.push({
      id: 'missing-referrer-policy',
      category: 'HTTP Headers',
      title: 'Referrer-Policy header missing',
      description:
        'Without this, the full URL (including paths and query params) is sent in the Referer header to third-party sites, potentially leaking sensitive data.',
      severity: 'low',
      evidence: "Header 'Referrer-Policy' is absent.",
      remediation: 'Add: Referrer-Policy: strict-origin-when-cross-origin',
      owasp: 'A02:2025',
    });
  }

  if (!h('permissions-policy')) {
    findings.push({
      id: 'missing-permissions-policy',
      category: 'HTTP Headers',
      title: 'Permissions-Policy header missing',
      description:
        'Permissions-Policy controls access to powerful browser APIs (camera, microphone, geolocation). Without it, embedded third-party content may access these on your page.',
      severity: 'info',
      evidence: "Header 'Permissions-Policy' is absent.",
      remediation: 'Add: Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()',
      owasp: 'A02:2025',
    });
  }

  return findings;
}

// ── 2. Info Leakage via Headers ──────────────────────────────────────────────
function checkInfoLeakageHeaders(headers: Headers): Finding[] {
  const findings: Finding[] = [];
  const server = headers.get('server') || '';
  const powered = headers.get('x-powered-by') || '';

  if (server && /[\d.]{3,}/.test(server)) {
    findings.push({
      id: 'server-version-disclosure',
      category: 'Information Leakage',
      title: 'Server header reveals version number',
      description:
        'Knowing the exact server version lets attackers search for known CVEs targeting that specific release.',
      severity: 'low',
      evidence: `Server: ${server}`,
      remediation:
        'Strip the version number from the Server header. In nginx: server_tokens off; In Apache: ServerTokens Prod',
      owasp: 'A05:2025',
    });
  }

  if (powered) {
    findings.push({
      id: 'x-powered-by-disclosure',
      category: 'Information Leakage',
      title: 'X-Powered-By header reveals technology',
      description:
        'This header discloses your backend language/framework (e.g., PHP/7.4, ASP.NET), providing a roadmap for targeted attacks.',
      severity: 'low',
      evidence: `X-Powered-By: ${powered}`,
      remediation:
        'Remove this header. In Express.js: app.disable("x-powered-by"). In PHP: set expose_php = Off in php.ini.',
      owasp: 'A05:2025',
    });
  }

  return findings;
}

// ── 3. Cookie Flags ──────────────────────────────────────────────────────────
/** Every Set-Cookie header, one entry each. */
function setCookies(headers: Headers): string[] {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

function checkCookies(headers: Headers): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();

  for (const raw of setCookies(headers)) {
    const name = (raw.split('=')[0] ?? '').trim();
    const lower = raw.toLowerCase();

    if (!seen.has(`httponly-${name}`) && !lower.includes('httponly')) {
      seen.add(`httponly-${name}`);
      findings.push({
        id: `cookie-no-httponly`,
        category: 'Session Security',
        title: `Cookie missing HttpOnly flag`,
        description:
          'Cookies without HttpOnly are accessible via JavaScript. A single XSS vulnerability can steal all such cookies.',
        severity: 'medium',
        evidence: `Set-Cookie: ${raw.substring(0, 120)}`,
        remediation: 'Add the HttpOnly attribute to all session and authentication cookies.',
        owasp: 'A07:2025',
      });
    }

    if (!seen.has(`secure-${name}`) && !lower.includes('secure')) {
      seen.add(`secure-${name}`);
      findings.push({
        id: `cookie-no-secure`,
        category: 'Session Security',
        title: `Cookie missing Secure flag`,
        description:
          'Cookies without the Secure flag can be transmitted over plain HTTP, exposing them to network sniffing.',
        severity: 'medium',
        evidence: `Set-Cookie: ${raw.substring(0, 120)}`,
        remediation: 'Add the Secure attribute to all cookies to restrict transmission to HTTPS.',
        owasp: 'A07:2025',
      });
    }

    if (!seen.has(`samesite-${name}`) && !lower.includes('samesite')) {
      seen.add(`samesite-${name}`);
      findings.push({
        id: `cookie-no-samesite`,
        category: 'Session Security',
        title: `Cookie missing SameSite attribute`,
        description:
          'Without SameSite, cookies are sent in cross-site requests, enabling CSRF attacks against your users.',
        severity: 'low',
        evidence: `Set-Cookie: ${raw.substring(0, 120)}`,
        remediation: 'Add SameSite=Strict or SameSite=Lax to all cookies.',
        owasp: 'A07:2025',
      });
    }
  }

  return findings;
}

// ── 4. HTTPS Redirect ────────────────────────────────────────────────────────
async function checkHttpsRedirect(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const httpUrl = baseUrl.replace(/^https:\/\//i, 'http://');
  if (httpUrl === baseUrl) return findings;

  const resp = await safeFetch(rt, httpUrl, { redirect: 'manual' }, 6000);
  if (!resp) return findings;
  discard(resp);

  const location = resp.headers.get('location') || '';
  const redirectsToHttps = location.startsWith('https://');

  if (resp.status >= 200 && resp.status < 300 && !redirectsToHttps) {
    findings.push({
      id: 'no-https-redirect',
      category: 'Secure Transmission',
      title: 'HTTP does not redirect to HTTPS',
      description:
        'Your site is accessible over unencrypted HTTP. Users who visit without explicitly typing https:// get an insecure connection.',
      severity: 'high',
      evidence: `HTTP request to ${httpUrl} returned ${resp.status} without an HTTPS redirect.`,
      remediation: 'Set up a permanent 301 redirect from HTTP to HTTPS at the server, load balancer, or CDN level.',
      owasp: 'A02:2025',
    });
  } else if ((resp.status === 301 || resp.status === 302) && !redirectsToHttps) {
    findings.push({
      id: 'http-redirect-not-https',
      category: 'Secure Transmission',
      title: 'HTTP redirect does not point to HTTPS',
      description: 'Your server redirects HTTP, but the redirect destination is not an HTTPS URL.',
      severity: 'medium',
      evidence: `HTTP ${resp.status} → Location: ${location}`,
      remediation: 'Ensure the redirect target uses https://',
      owasp: 'A02:2025',
    });
  }

  return findings;
}

// ── 5. CORS ──────────────────────────────────────────────────────────────────
async function checkCors(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const resp = await safeFetch(rt, baseUrl, { headers: { Origin: PROBE_ORIGIN } });
  if (!resp) return findings;
  discard(resp);

  const acao = resp.headers.get('access-control-allow-origin') || '';
  const acac = resp.headers.get('access-control-allow-credentials') || '';

  if (acao === '*' && acac === 'true') {
    findings.push({
      id: 'cors-wildcard-with-credentials',
      category: 'CORS Misconfiguration',
      title: 'CORS wildcard (*) combined with credentials=true',
      description:
        'This combination is the most dangerous CORS misconfiguration. Any website can make authenticated requests to your API on behalf of your users.',
      severity: 'critical',
      evidence: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
      remediation:
        'Never use Access-Control-Allow-Origin: * with credentials. Whitelist specific trusted origins explicitly.',
      owasp: 'A01:2025',
    });
  } else if (acao === PROBE_ORIGIN) {
    findings.push({
      id: 'cors-origin-reflection',
      category: 'CORS Misconfiguration',
      title: 'CORS reflects arbitrary Origin — any site can call your API',
      description:
        'The server trusts any Origin header it receives, allowing arbitrary websites to make cross-origin requests and read responses.',
      severity: acac === 'true' ? 'critical' : 'high',
      evidence: `Sent Origin: ${PROBE_ORIGIN}\nGot Access-Control-Allow-Origin: ${acao}`,
      remediation:
        'Maintain a strict allowlist of trusted origins. Avoid dynamic origin reflection based on the request header.',
      owasp: 'A01:2025',
    });
  } else if (acao === '*') {
    findings.push({
      id: 'cors-wildcard',
      category: 'CORS Misconfiguration',
      title: 'CORS allows all origins (*)',
      description:
        'Access-Control-Allow-Origin: * is acceptable for public read-only APIs but risky for any endpoints that return user-specific data.',
      severity: 'info',
      evidence: `Access-Control-Allow-Origin: ${acao}`,
      remediation: 'If this is an authenticated API, restrict allowed origins to your own domains.',
      owasp: 'A01:2025',
    });
  }

  return findings;
}

// ── 6. HTTP Methods ──────────────────────────────────────────────────────────
async function checkHttpMethods(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const resp = await safeFetch(rt, baseUrl, { method: 'OPTIONS' }, 6000);
  if (!resp) return findings;
  discard(resp);

  const allow = resp.headers.get('allow') || '';
  const upper = allow.toUpperCase();

  if (upper.includes('TRACE')) {
    findings.push({
      id: 'trace-enabled',
      category: 'HTTP Methods',
      title: 'HTTP TRACE method is enabled',
      description:
        'TRACE causes the server to echo back the request, including HTTP headers. Attackers can exploit this to steal HttpOnly cookies via Cross-Site Tracing (XST).',
      severity: 'medium',
      evidence: `OPTIONS response — Allow: ${allow}`,
      remediation:
        'Disable TRACE in your server config. Apache: TraceEnable Off. Nginx: limit_except GET POST { deny all; }',
      owasp: 'A05:2025',
    });
  }

  if (upper.includes('PUT') || upper.includes('DELETE')) {
    findings.push({
      id: 'dangerous-methods',
      category: 'HTTP Methods',
      title: 'Dangerous HTTP methods enabled (PUT/DELETE)',
      description:
        'PUT and DELETE available on public endpoints can allow unauthorized data modification unless properly protected by authentication.',
      severity: 'medium',
      evidence: `OPTIONS response — Allow: ${allow}`,
      remediation:
        'Disable PUT and DELETE at the web server level unless explicitly required by your API, and protect them with authentication.',
      owasp: 'A01:2025',
    });
  }

  return findings;
}

// ── 7. SRI ───────────────────────────────────────────────────────────────────
function checkSri(tags: Tag[], siteOrigin: string): Finding[] {
  const findings: Finding[] = [];
  const siteHost = new URL(siteOrigin).hostname;

  // A file on the site's own host, even written as a full URL, has no third party to trust.
  const isExternal = (url: string) => {
    if (!/^https?:\/\//i.test(url)) return false;
    try {
      return new URL(url).hostname !== siteHost;
    } catch {
      return false;
    }
  };

  const missing = tags
    .filter((tag) => !('integrity' in tag.attrs))
    .map((tag) => {
      if (tag.name === 'script') return tag.attrs.src || '';
      return tag.name === 'link' && /\.css/i.test(tag.attrs.href || '') ? (tag.attrs.href ?? '') : '';
    })
    .filter(isExternal);

  if (missing.length > 0) {
    const examples = missing
      .slice(0, 2)
      .map((url) => url.substring(0, 120))
      .join('\n');
    findings.push({
      id: 'missing-sri',
      category: 'Modern Web',
      title: `${missing.length} external resource(s) missing Subresource Integrity (SRI)`,
      description:
        'External scripts and stylesheets without integrity checks can be silently replaced by a compromised CDN to inject malicious code into your page.',
      severity: 'medium',
      evidence: `${missing.length} external resource(s) without integrity attribute:\n${examples}`,
      remediation:
        "Add integrity and crossorigin attributes: <script src='...' integrity='sha384-...' crossorigin='anonymous'>. Generate hashes at srihash.org.",
      owasp: 'A08:2025',
    });
  }

  return findings;
}

// ── 8. Mixed Content ─────────────────────────────────────────────────────────
// What a browser loads by itself. A link it only follows when clicked (<a href>, <link rel="alternate">) isn't mixed
// content; a form that posts over HTTP has its own check (insecure-form-action).
const LOADED_FROM: Record<string, string> = {
  script: 'src',
  img: 'src',
  iframe: 'src',
  frame: 'src',
  audio: 'src',
  video: 'src',
  source: 'src',
  track: 'src',
  embed: 'src',
  object: 'data',
};
const LOADED_LINK_RELS = /(?:^|\s)(?:stylesheet|icon|apple-touch-icon|preload|modulepreload|manifest)(?:\s|$)/i;
const PAGE_TAGS = new Set(['link', ...Object.keys(LOADED_FROM)]);

function checkMixedContent(tags: Tag[], protocol: string): Finding[] {
  const findings: Finding[] = [];
  if (protocol !== 'https:') return findings;

  const insecure = tags
    .map((tag) => {
      if (tag.name === 'link') return LOADED_LINK_RELS.test(tag.attrs.rel || '') ? tag.attrs.href : '';
      return tag.attrs[LOADED_FROM[tag.name] ?? 'src'];
    })
    .filter((url): url is string => /^http:\/\//i.test(url || ''));

  if (insecure.length > 0) {
    findings.push({
      id: 'mixed-content',
      category: 'Secure Transmission',
      title: `Mixed content: ${insecure.length} HTTP resource(s) loaded on HTTPS page`,
      description:
        'HTTP assets on an HTTPS page can be intercepted and swapped by a MITM attacker, compromising the integrity of the entire page.',
      severity: 'high',
      evidence: `Found ${insecure.length} insecure (http://) resource reference(s) in page source:\n${insecure
        .slice(0, 3)
        .map((url) => url.substring(0, 120))
        .join('\n')}`,
      remediation:
        'Change all resource URLs to https:// or use protocol-relative URLs (//). Update CDN and asset configurations.',
      owasp: 'A02:2025',
    });
  }

  return findings;
}

// ── 9. Sensitive Data in Source ──────────────────────────────────────────────
// A value's name proves nothing. On a sample of 110 real homepages, all 8 sites with an "apiKey"-style value held a key
// meant to be public (analytics, search and bug-tracking keys). Only a server key's own format is proof.
const API_KEY_VALUE = /(?<![a-zA-Z])(api[_-]?key|apikey)\s*[:=]\s*["']([a-zA-Z0-9_-]{20,})["']/gi;
const SERVER_KEY_FORMAT = /^(?:sk[-_]|rk_|xox[a-z]-|gh[a-z]_|github_pat_|glpat-)/;
// A password has no spaces, a digit and no code around it. Labels don't: SHOW_RESET_PASSWORD:"Show Reset Password View",
// "reset password: ",l(t)) in minified code, password: "Passwort" on translated pages, password: "current-password" in forms.
const PASSWORD_VALUE = /(?<![a-zA-Z])password\s*[:=]\s*["']([^"'\s]{8,})["']/gi;
const looksLikePassword = (value: string) => /\d/.test(value) && !/[(){}[\];,<>=$]/.test(value);

function secretFinding(name: string): Finding {
  return {
    id: `source-leak-${name.toLowerCase().replace(/\s+/g, '-')}`,
    category: 'Information Leakage',
    title: `Potential ${name} found in page source`,
    description: `A pattern matching a ${name} was detected in the page HTML/JS. Credentials in client-side code are visible to anyone who views your page source.`,
    severity: 'critical',
    evidence: `Pattern matching "${name}" found in publicly accessible page source. Rotate this credential immediately.`,
    remediation:
      'Remove all credentials from frontend code. Use environment variables server-side. Rotate the leaked credential immediately.',
    owasp: 'A09:2025',
  };
}

function checkSensitiveDataInSource(html: string): Finding[] {
  const findings: Finding[] = [];

  const patterns = [
    { regex: /AKIA[A-Z0-9]{16}/g, name: 'AWS Access Key ID' },
    { regex: /sk-[a-zA-Z0-9]{32,}/g, name: 'OpenAI API Key' },
    { regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, name: 'Private Key' },
  ];

  for (const { regex, name } of patterns) {
    if (regex.test(html)) findings.push(secretFinding(name));
  }

  const apiKeys = [...html.matchAll(API_KEY_VALUE)];
  if (apiKeys.some((match) => SERVER_KEY_FORMAT.test(match[2] ?? ''))) {
    findings.push(secretFinding('API Key'));
  } else if (apiKeys.length > 0) {
    findings.push({
      ...secretFinding('API Key'),
      title: `${apiKeys.length} key(s) in the page source: check they are meant to be public`,
      description:
        'Analytics, search, maps and Firebase keys are made to sit in the page, so this is often fine. A key that gives access to private data or paid services would be a real leak.',
      severity: 'info',
      evidence: apiKeys
        .slice(0, 3)
        .map((match) => `${match[1]} = "${(match[2] ?? '').slice(0, 6)}…"`)
        .join('\n'),
      remediation:
        'Check what each key can do. Restrict public keys by domain or to read-only access. Move anything else to the server and replace it.',
    });
  }

  if ([...html.matchAll(PASSWORD_VALUE)].some((match) => looksLikePassword(match[1] ?? ''))) {
    findings.push(secretFinding('Hardcoded Password'));
  }

  return findings;
}

// ── 10. Forms / CSRF ─────────────────────────────────────────────────────────
function checkForms(html: string): Finding[] {
  const findings: Finding[] = [];
  const forms = [...html.matchAll(/<form[^>]*method=["']post["'][^>]*>[\s\S]*?<\/form>/gi)];

  for (const m of forms) {
    const body = m[0];
    if (!/(?:csrf|_token|authenticity_token|__RequestVerificationToken|nonce)/i.test(body)) {
      findings.push({
        id: 'missing-csrf-token',
        category: 'Session Security',
        title: 'POST form without visible CSRF protection',
        description:
          'A POST form was found without a CSRF token. Cross-Site Request Forgery allows malicious sites to submit forms on behalf of logged-in users.',
        severity: 'medium',
        evidence: 'POST form found without a CSRF token hidden input.',
        remediation:
          'Add a CSRF token to all state-changing forms. Most frameworks auto-generate these (Django: {% csrf_token %}, Rails: form_authenticity_token, Laravel: @csrf).',
        owasp: 'A01:2025',
      });
      break;
    }
  }

  const pwFields = [...html.matchAll(/<input[^>]+type=["']password["'][^>]*>/gi)];
  for (const f of pwFields) {
    const tag = f[0].toLowerCase();
    if (!tag.includes('autocomplete=')) {
      findings.push({
        id: 'password-autocomplete',
        category: 'Authentication',
        title: 'Password field allows browser autocomplete',
        description:
          'Password inputs without autocomplete="off" allow browsers to cache credentials, which can be extracted from browser history.',
        severity: 'low',
        evidence: 'Password input found without autocomplete attribute.',
        remediation:
          'Set autocomplete="current-password" on login fields and autocomplete="new-password" on registration fields.',
        owasp: 'A07:2025',
      });
      break;
    }
  }

  return findings;
}

// ── 11. Technology Fingerprinting ────────────────────────────────────────────
function checkTechFingerprint(html: string): Finding[] {
  const findings: Finding[] = [];
  const isWordPress = html.includes('wp-content') || html.includes('wp-includes') || html.includes('/wp-json/');

  if (isWordPress) {
    findings.push({
      id: 'wordpress-detected',
      category: 'Technology Fingerprinting',
      title: 'WordPress CMS detected',
      description:
        'WordPress installations require regular maintenance. Default paths (/wp-admin, /xmlrpc.php, /wp-json/) are common targets for automated attacks.',
      severity: 'info',
      evidence: 'WordPress-specific paths (wp-content / wp-includes / wp-json) found in page source.',
      remediation:
        'Keep WordPress core, themes, and plugins up to date. Disable XML-RPC if unused. Consider hiding the WordPress version number.',
      owasp: 'A06:2025',
    });
  }

  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i);
  if (generator) {
    findings.push({
      id: 'generator-meta-tag',
      category: 'Information Leakage',
      title: `Generator meta tag reveals CMS/framework: "${generator[1]}"`,
      description:
        'The generator meta tag discloses the exact platform and often version, helping attackers choose targeted exploits.',
      severity: 'info',
      evidence: `<meta name="generator" content="${generator[1]}">`,
      remediation: 'Remove or suppress the generator meta tag in your CMS or framework settings.',
      owasp: 'A05:2025',
    });
  }

  return findings;
}

// ── 12. Sensitive Files ──────────────────────────────────────────────────────
// A 200 proves nothing: many sites answer every path with their homepage, and a server that runs wp-config.php answers
// 200 with an empty page, leaking nothing. So each file has to look like itself. `html: true` is for the ones that can
// really come back as a web page. Only the start of a file is read, never kept, and never shown in a result.
const ENV_FILE = /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/m;
const PHP_SOURCE = /<\?php|DB_PASSWORD|DB_NAME/;
const SQL_DUMP = /\b(?:CREATE TABLE|INSERT INTO|DROP TABLE|MySQL dump|PostgreSQL database dump)\b/i;
const LOG_FILE = /\b(?:error|warning|notice|fatal|exception|debug)\b|\d{4}[-/]\d{2}[-/]\d{2}/i;

interface SensitiveFile {
  path: string;
  severity: Finding['severity'];
  name: string;
  looks: RegExp;
  html?: boolean;
}

const SENSITIVE_FILES: SensitiveFile[] = [
  { path: '/.env', severity: 'critical', name: '.env environment file', looks: ENV_FILE },
  { path: '/.env.local', severity: 'critical', name: '.env.local file', looks: ENV_FILE },
  { path: '/.env.production', severity: 'critical', name: '.env.production file', looks: ENV_FILE },
  {
    path: '/.git/HEAD',
    severity: 'critical',
    name: '.git repository',
    looks: /^(?:ref: refs\/|[0-9a-f]{40}\s*$)/,
  },
  {
    path: '/wp-config.php',
    severity: 'critical',
    name: 'WordPress config (wp-config.php)',
    looks: PHP_SOURCE,
    html: true,
  },
  { path: '/backup.sql', severity: 'critical', name: 'Database backup (backup.sql)', looks: SQL_DUMP },
  { path: '/dump.sql', severity: 'critical', name: 'Database dump (dump.sql)', looks: SQL_DUMP },
  { path: '/database.sql', severity: 'critical', name: 'Database file (database.sql)', looks: SQL_DUMP },
  {
    path: '/phpinfo.php',
    severity: 'high',
    name: 'PHP info page (phpinfo.php)',
    looks: /phpinfo\(\)|PHP Version/i,
    html: true,
  },
  { path: '/config.php', severity: 'high', name: 'PHP config (config.php)', looks: PHP_SOURCE, html: true },
  { path: '/web.config', severity: 'high', name: '.NET web.config', looks: /<configuration\b/i },
  {
    path: '/.htaccess',
    severity: 'high',
    name: 'Apache .htaccess',
    looks:
      /^\s*(?:RewriteEngine|RewriteRule|RewriteCond|<IfModule|Options|Order|Deny|Allow|Require|AuthType|php_(?:flag|value))\b/im,
  },
  {
    path: '/adminer.php',
    severity: 'high',
    name: 'Adminer database manager',
    looks: /adminer\.org|auth\[driver\]/i,
    html: true,
  },
  { path: '/debug.log', severity: 'medium', name: 'Debug log file', looks: LOG_FILE },
  { path: '/error.log', severity: 'medium', name: 'Error log file', looks: LOG_FILE },
  { path: '/.DS_Store', severity: 'low', name: 'macOS .DS_Store file', looks: /Bud1/ },
  {
    path: '/composer.json',
    severity: 'low',
    name: 'composer.json dependency list',
    looks: /"(?:require|autoload|name)"\s*:/,
  },
  {
    path: '/package.json',
    severity: 'low',
    name: 'package.json dependency list',
    looks: /"(?:dependencies|devDependencies|scripts|name)"\s*:/,
  },
];

/** Keeps the findings of the checks that finished, dropping the ones that failed or found nothing. */
function settled(results: PromiseSettledResult<Finding | null>[]): Finding[] {
  return results.flatMap((r) => (r.status === 'fulfilled' && r.value !== null ? [r.value] : []));
}

async function checkSensitiveFiles(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const checks = SENSITIVE_FILES.map(async ({ path, severity, name, looks, html }): Promise<Finding | null> => {
    // A redirect isn't the file either. Not following them also keeps the scan to a small number of requests.
    const resp = await safeFetch(rt, `${baseUrl}${path}`, { redirect: 'manual' }, 5000);
    if (resp?.status !== 200 || (!html && /text\/html/i.test(resp.headers.get('content-type') || ''))) {
      discard(resp);
      return null;
    }
    if (looks.test(await readStart(resp))) {
      return {
        id: `exposed-${path.replace(/[^a-z0-9]/gi, '-').toLowerCase()}`,
        category: 'Sensitive File Exposure',
        title: `Sensitive file publicly accessible: ${name}`,
        description: `The file ${path} is publicly accessible and likely contains sensitive information such as credentials, database connection strings, or system internals.`,
        severity,
        evidence: `GET ${baseUrl}${path} returned HTTP 200 OK, and the response looks like the real file (its contents are not shown here).`,
        remediation: `Block public access to ${path} via your web server configuration. Add deny rules in nginx, Apache, or Cloudflare firewall rules.`,
        owasp: 'A05:2025',
      };
    }
    return null;
  });

  return settled(await Promise.allSettled(checks));
}

// ── 13. Admin URL Exposure ───────────────────────────────────────────────────
const PASSWORD_FIELD = /<input\b[^>]*\btype\s*=\s*["']?password/i;
const ADMIN_TITLE = /\b(?:admin|administrator|administration|dashboard|phpmyadmin|adminer|log\s?in|sign\s?in)\b/i;

function pageTitle(html: string): string {
  return (/<title\b[^>]*>([^<]*)/i.exec(html)?.[1] || '').trim();
}

/** A login form or an admin title, on a page that isn't just the homepage answering every path. */
function looksLikeAdminPage(html: string, homeHtml: string): boolean {
  if (PASSWORD_FIELD.test(html) && !PASSWORD_FIELD.test(homeHtml)) return true;
  const title = pageTitle(html);
  return ADMIN_TITLE.test(title) && title !== pageTitle(homeHtml) && !/not found|404/i.test(title);
}

/** Follows a redirect only if it just adds or drops the trailing slash. Any other redirect isn't this page. */
async function fetchSamePage(rt: Runtime, url: string, timeoutMs: number): Promise<Response | null> {
  const resp = await safeFetch(rt, url, { redirect: 'manual' }, timeoutMs);
  if (!resp || resp.status < 300 || resp.status >= 400) return resp;
  discard(resp);
  const from = new URL(url);
  const to = new URL(resp.headers.get('location') || '', url);
  const samePage = to.origin === from.origin && to.pathname.replace(/\/$/, '') === from.pathname.replace(/\/$/, '');
  return samePage ? safeFetch(rt, to.href, { redirect: 'manual' }, timeoutMs) : null;
}

async function checkAdminUrls(rt: Runtime, baseUrl: string, homeHtml: string): Promise<Finding[]> {
  const targets: { path: string; severity: Finding['severity']; name: string }[] = [
    { path: '/phpmyadmin', severity: 'high', name: 'phpMyAdmin' },
    { path: '/adminer', severity: 'high', name: 'Adminer' },
    { path: '/admin', severity: 'medium', name: 'Admin panel' },
    { path: '/wp-login.php', severity: 'medium', name: 'WordPress login' },
    { path: '/administrator', severity: 'medium', name: 'Admin panel' },
    { path: '/cpanel', severity: 'medium', name: 'cPanel' },
  ];

  const checks = targets.map(async ({ path, severity, name }): Promise<Finding | null> => {
    const resp = await fetchSamePage(rt, `${baseUrl}${path}`, 4000);
    if (resp?.status !== 200) {
      discard(resp);
      return null;
    }
    if (looksLikeAdminPage(await readStart(resp), homeHtml)) {
      return {
        id: `admin-exposed-${path.replace(/[^a-z0-9]/gi, '-').toLowerCase()}`,
        category: 'Information Leakage',
        title: `Admin interface accessible: ${name} at ${path}`,
        description: `An administrative interface is reachable from the public internet at ${path}. This greatly increases your attack surface for brute-force and targeted attacks.`,
        severity,
        evidence: `GET ${baseUrl}${path} returned HTTP ${resp.status} with a login form or an admin page title.`,
        remediation: 'Restrict admin URLs by IP allowlist, move to a non-standard path, or place behind VPN/SSO.',
        owasp: 'A05:2025',
      };
    }
    return null;
  });

  return settled(await Promise.allSettled(checks));
}

// ── 14. Error Page Analysis ──────────────────────────────────────────────────
async function checkErrorPages(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const noise = Math.random().toString(36).slice(2, 10);
  const resp = await safeFetch(rt, `${baseUrl}/page-not-found-${noise}`, {}, 7000);
  if (!resp) return findings;

  // Only what the page says. Links and scripts aren't a leak: a site's menu may link to /vetted/home/bathroom/.
  const body = visibleText(
    await readText(resp, rt.maxBodyBytes).then(
      (r) => r.text,
      () => '',
    ),
  );
  if (!body) return findings;

  const stackTracePatterns = [
    /at\s+\w[\w.]*\s*\([^)]+\.(?:js|ts|py|rb|php):\d+:\d+\)/,
    /Traceback\s+\(most recent call last\)/i,
    /Exception in thread/i,
    /Fatal error:/i,
    /\bstackTrace\b/,
    /at (?:Object|Function|Array)\.<anonymous>/,
  ];

  const pathPatterns = [
    /[A-Z]:\\(?:Users|inetpub|Program Files)\\/i,
    /\/(?:home|var\/www|usr\/local|srv)\/[a-z_-]+\//i,
    /\/app\/(?:src|lib|dist)\//,
  ];

  const versionPatterns = [
    /(?:apache|nginx|iis|tomcat|express)\s*\/\s*\d+\.\d+/i,
    /PHP\/\d+\.\d+\.\d+/i,
    /Python\/\d+\.\d+/i,
    /Ruby\/\d+\.\d+/i,
  ];

  if (stackTracePatterns.some((p) => p.test(body))) {
    findings.push({
      id: 'error-stack-trace',
      category: 'Information Leakage',
      title: 'Stack trace exposed in error response',
      description:
        'Your error pages reveal internal code structure including file names, line numbers, and call chains, giving attackers a detailed map of your application.',
      severity: 'high',
      evidence: `Stack trace pattern detected in response to non-existent URL (/${noise})`,
      remediation:
        'Set NODE_ENV=production (or equivalent). Configure a custom error handler that shows generic messages. Never expose stack traces in production.',
      owasp: 'A05:2025',
    });
  }

  if (pathPatterns.some((p) => p.test(body))) {
    findings.push({
      id: 'error-path-disclosure',
      category: 'Information Leakage',
      title: 'File system paths exposed in error response',
      description:
        'Error pages reveal server-side file system paths, helping attackers understand your directory structure.',
      severity: 'medium',
      evidence: `Server file path pattern detected in error response.`,
      remediation: 'Disable detailed error messages in production. Use a generic error page.',
      owasp: 'A05:2025',
    });
  }

  if (versionPatterns.some((p) => p.test(body))) {
    findings.push({
      id: 'error-version-disclosure',
      category: 'Information Leakage',
      title: 'Server version disclosed in error page',
      description:
        'Error pages reveal the exact software version, enabling attackers to lookup known CVEs for that version.',
      severity: 'medium',
      evidence: `Version string pattern detected in error response.`,
      remediation: 'Suppress version information from error pages via server configuration.',
      owasp: 'A05:2025',
    });
  }

  return findings;
}

// ── 15. security.txt ─────────────────────────────────────────────────────────
async function checkSecurityTxt(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const resp = await safeFetch(rt, `${baseUrl}/.well-known/security.txt`, {}, 5000);
  // RFC 9116 requires a Contact line; a homepage answering every path doesn't have one.
  const found = resp?.status === 200 && /^\s*contact\s*:/im.test(await readStart(resp));
  if (!found) {
    discard(resp);
    return [
      {
        id: 'missing-security-txt',
        category: 'Security Policy',
        title: 'security.txt not found',
        description:
          'security.txt (RFC 9116) tells security researchers how to responsibly disclose vulnerabilities they find on your site. Its absence means researchers may have no channel to report issues.',
        severity: 'info',
        evidence: `/.well-known/security.txt returned ${resp?.status === 200 ? 'a page without a Contact line' : (resp?.status ?? 'no response')}`,
        remediation: 'Create /.well-known/security.txt with a Contact field. Generate one at securitytxt.org.',
        owasp: 'A05:2025',
      },
    ];
  }
  return [];
}

// ── 16. robots.txt Analysis ──────────────────────────────────────────────────
async function checkRobotsTxt(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const resp = await safeFetch(rt, `${baseUrl}/robots.txt`, {}, 5000);
  if (!resp || resp.status !== 200) {
    discard(resp);
    return findings;
  }

  const body = await readText(resp, rt.maxBodyBytes).then(
    (r) => r.text,
    () => '',
  );
  const sensitive = body.match(
    /Disallow:\s*(\/[^\s]*(?:admin|api|config|backup|private|secret|internal|upload|cms)[^\s]*)/gi,
  );

  if (sensitive && sensitive.length > 0) {
    findings.push({
      id: 'robots-reveals-paths',
      category: 'Information Leakage',
      title: 'robots.txt exposes sensitive internal paths',
      description:
        'Disallowed paths in robots.txt are publicly visible and can unintentionally guide attackers to admin panels, APIs, or private directories.',
      severity: 'low',
      evidence: sensitive.slice(0, 3).join('\n'),
      remediation:
        "Don't rely on robots.txt for security. Protect sensitive paths with authentication regardless of whether they're in robots.txt.",
      owasp: 'A05:2025',
    });
  }

  return findings;
}

// ── 17. Open Redirect ────────────────────────────────────────────────────────
async function checkOpenRedirect(rt: Runtime, baseUrl: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const params = ['redirect', 'url', 'next', 'return', 'returnUrl', 'goto'];

  for (const param of params.slice(0, 4)) {
    const resp = await safeFetch(
      rt,
      `${baseUrl}?${param}=${encodeURIComponent(PROBE_ORIGIN)}`,
      { redirect: 'manual' },
      4000,
    );
    if (resp) {
      discard(resp);
      const loc = resp.headers.get('location') || '';
      if (loc.startsWith(PROBE_ORIGIN)) {
        findings.push({
          id: 'open-redirect',
          category: 'Injection',
          title: `Open redirect via ?${param}= parameter`,
          description:
            'The server redirects users to arbitrary external URLs without validation, enabling phishing attacks that start from your trusted domain.',
          severity: 'medium',
          evidence: `GET ${baseUrl}?${param}=${PROBE_ORIGIN}\nLocation: ${loc}`,
          remediation:
            'Validate redirect destinations against a whitelist of allowed domains. Never redirect to user-supplied external URLs.',
          owasp: 'A01:2025',
        });
        break;
      }
    }
  }

  return findings;
}

// ── Main orchestrator ────────────────────────────────────────────────────────
/**
 * Where the site really answers: the probes go straight there, because a redirect from the bare domain to www on every
 * probe doubles the requests. A redirect to another domain (a login provider, a parking page) isn't the site, so the
 * probes then stay on what was typed.
 */
function siteOriginOf(base: string, resp: Response): string {
  try {
    const typed = new URL(base).hostname.replace(/^www\./, '');
    const final = new URL(resp.url);
    const host = final.hostname.replace(/^www\./, '');
    return host === typed || host.endsWith(`.${typed}`) || typed.endsWith(`.${host}`) ? final.origin : base;
  } catch {
    return base;
  }
}

/**
 * Scans a site's security: response headers, cookies, CORS, HTTP methods, exposed files and admin paths, error pages,
 * page source (mixed content, SRI, leaked keys, forms) and security.txt. Only the origin of `url` is used.
 *
 * @example
 * const result = await scanSecurity('https://example.com');
 * console.log(result.score, result.findings.map((f) => f.id));
 */
export async function scanSecurity(url: string | URL, options: ScanOptions = {}): Promise<SecurityScanResult> {
  const targetUrl = resolveScanTarget(url, options);
  const rt = createRuntime(options);
  const base = targetUrl.origin;
  const ownZone = isOwnZone(targetUrl.hostname, rt.ownHost);

  // Fetch main page first — needed for header + body checks
  // What a browser asks for. Without it some sites answer 404, as an API would.
  const mainResp = await safeFetch(rt, base, {
    redirect: 'follow',
    headers: { Accept: 'text/html,application/xhtml+xml' },
  });
  if (!mainResp) {
    throw new ScanError('Could not reach the site. It may be down or blocking automated requests.', 'unreachable');
  }

  const headers = mainResp.headers;
  const main = await readText(mainResp, rt.maxBodyBytes).catch(() => ({ text: '', truncated: false }));
  const body = main.text;
  const notThePage = notThePageMessage(mainResp.status, body);
  if (notThePage) throw new ScanError(notThePage, 'not-a-page');

  const siteOrigin = siteOriginOf(base, mainResp);
  const tags = readTags(body, PAGE_TAGS);
  const none = (): Promise<Finding[]> => Promise.resolve([]);

  // All async checks run concurrently. The ones that need a probe are skipped when `active` is false.
  const results = await Promise.allSettled([
    ownZone ? none() : checkHttpsRedirect(rt, siteOrigin),
    rt.active ? checkCors(rt, siteOrigin) : none(),
    rt.active ? checkHttpMethods(rt, siteOrigin) : none(),
    rt.active ? checkSensitiveFiles(rt, siteOrigin) : none(),
    rt.active ? checkAdminUrls(rt, siteOrigin, body) : none(),
    checkErrorPages(rt, siteOrigin),
    checkSecurityTxt(rt, siteOrigin),
    checkRobotsTxt(rt, siteOrigin),
    rt.active ? checkOpenRedirect(rt, siteOrigin) : none(),
  ]);

  const findings: Finding[] = [];

  // Header / body based checks
  findings.push(
    ...checkSecurityHeaders(headers, ownZone),
    ...checkInfoLeakageHeaders(headers),
    ...checkCookies(headers),
    ...checkTechFingerprint(body),
  );
  if (body) {
    findings.push(
      ...checkSri(tags, siteOrigin),
      ...checkMixedContent(tags, targetUrl.protocol),
      ...checkSensitiveDataInSource(body),
      ...checkForms(body),
    );
  }

  // Async check results
  for (const r of results) {
    if (r.status === 'fulfilled') findings.push(...r.value);
  }

  findings.push(...runExtendedSecurityChecks({ headers, body, protocol: targetUrl.protocol }));
  if (main.truncated) findings.push(truncatedFinding(rt.maxBodyBytes));

  const unique = uniqueFindings(findings);

  const passed = complementPasses(SECURITY_PASS_DEFS, unique, {
    headers,
    body,
    base,
    protocol: targetUrl.protocol,
    hasCookies: setCookies(headers).length > 0,
    ownZone,
    active: rt.active,
  });

  return finalizeScan(unique, passed, 'security', { target: base });
}
