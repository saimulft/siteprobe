<h1 align="center">siteprobe</h1>

<p align="center">
  A security headers checker and website scanner: scan a website for security, SEO and speed problems with nothing but <code>fetch</code>.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/siteprobe"><img alt="npm version" src="https://img.shields.io/npm/v/siteprobe" /></a>
  <a href="https://www.npmjs.com/package/siteprobe"><img alt="license" src="https://img.shields.io/npm/l/siteprobe" /></a>
  <a href="https://www.npmjs.com/package/siteprobe"><img alt="node version" src="https://img.shields.io/node/v/siteprobe" /></a>
</p>

<p align="center">
  <a href="https://oss.saimulislam.com/siteprobe/">Guide, examples and FAQ</a> ·
  <a href="https://www.npmjs.com/package/siteprobe">npm</a> ·
  <a href="https://github.com/saimulft/siteprobe">GitHub</a> ·
  <a href="https://github.com/saimulft/siteprobe/blob/main/CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <a href="https://oss.saimulislam.com/siteprobe/">
  <img alt="siteprobe run on example.com in a terminal: security 64 out of 100 grade D, SEO 40 grade F, speed 95 grade A, then each finding with its severity and the fix" src="https://oss.saimulislam.com/shots/siteprobe/scan.webp" width="880" />
  </a>
</p>

<p align="center">
  <b>One command, three reports.</b> Security headers and cookies, the SEO basics and page speed, each scored, with a fix hint for every finding. The output fades out here; the real run prints all of it.
</p>

siteprobe powers the free security scanner at https://developerlook.com/security-scanner.

It fetches a page and the few files around it (robots.txt, sitemap.xml, security.txt, a sample of its CSS and JS), runs about a hundred checks, and returns a score, a grade and findings with evidence and a fix hint for each. It has no dependencies and no headless browser, so it runs anywhere `fetch` does: Node 20+, Cloudflare Workers, Deno and Bun. [Lighthouse](https://github.com/GoogleChrome/lighthouse) needs a headless Chrome and measures a rendered page; Mozilla's HTTP Observatory only looks at security headers. siteprobe reads the HTML and headers the server sends, and covers security, SEO and speed in one pass.

## See it work

### It runs a live scanner

The free website scanner on developerlook.com runs on siteprobe.

<img alt="The free security scanner on developerlook.com showing example.com with a score of 55 out of 100 and grade D" src="https://oss.saimulislam.com/shots/siteprobe/developerlook-scanner.webp" width="880" />

More examples and the FAQ are on the [guide](https://oss.saimulislam.com/siteprobe/).

## Install

```sh
npm install siteprobe
```

Or run it without installing:

```sh
npx siteprobe https://example.com
```

## CLI

```
siteprobe <url> [--only security,seo,speed] [--json] [--fail-on high|medium|low|none] [--no-active] [--timeout ms]
```

| Option               | Meaning                                                                                                             |
| -------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `--only <list>`      | Scans to run, comma-separated: `security`, `seo`, `speed`. Default: all three.                                      |
| `--json`             | Print the full report as JSON.                                                                                      |
| `--fail-on <level>`  | Exit 1 if a finding is at or above `critical`, `high` (default), `medium` or `low`. `none` never fails on findings. |
| `--no-active`        | Send only ordinary GET requests. See [Responsible use](#responsible-use).                                           |
| `--max-body <bytes>` | Most bytes to read from any response. Default: 5242880 (5 MiB).                                                     |
| `--timeout <ms>`     | Timeout for each request. Default: 3 to 15 seconds, depending on the request.                                       |
| `--allow-private`    | Allow localhost and private network addresses (refused by default).                                                 |
| `--verbose`          | Also list info-level findings, which are advisory and never lower the score.                                        |

Exit codes: `0` nothing at or above `--fail-on`; `1` a finding at or above `--fail-on`, or a scan could not run (site unreachable, blocked, not a page); `2` usage error.

```sh
npx siteprobe https://example.com --only security
```

```
siteprobe https://example.com

security   53/100  F  2 high, 4 medium, 4 low, 4 info, 13 passed

HIGH (2)
  [security] Content-Security-Policy header missing (missing-csp)
      Fix: Add a Content-Security-Policy header. Minimum: Content-Security-Policy: default-src 'self'
  [security] HSTS (HTTP Strict-Transport-Security) not configured (missing-hsts)
      Fix: Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload

MEDIUM (4)
  [security] Clickjacking protection missing (missing-xfo)
      Fix: Add: X-Frame-Options: SAMEORIGIN — or use CSP: Content-Security-Policy: frame-ancestors 'self'
  [security] Cookie missing HttpOnly flag (cookie-no-httponly)
      Fix: Add the HttpOnly attribute to all session and authentication cookies.
  [security] Cookie missing Secure flag (cookie-no-secure)
      Fix: Add the Secure attribute to all cookies to restrict transmission to HTTPS.
  [security] 1 external resource(s) missing Subresource Integrity (SRI) (missing-sri)
      Fix: Add integrity and crossorigin attributes: <script src='...' integrity='sha384-...' crossorigin='anonymous'>. Generate hashes at srihash.org.

LOW (4)
  [security] Referrer-Policy header missing (missing-referrer-policy)
      Fix: Add: Referrer-Policy: strict-origin-when-cross-origin
  [security] Server header reveals version number (server-version-disclosure)
      Fix: Strip the version number from the Server header. In nginx: server_tokens off; In Apache: ServerTokens Prod
  [security] Cookie missing SameSite attribute (cookie-no-samesite)
      Fix: Add SameSite=Strict or SameSite=Lax to all cookies.
  [security] Cross-Origin-Opener-Policy (COOP) missing (missing-coop)
      Fix: Add: Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if needed).

4 info finding(s) hidden. Use --verbose to list them.
```

(That output is from a small local test site, with its address replaced by example.com.)

In CI, fail the build on anything medium or worse:

```sh
npx siteprobe https://staging.example.com --fail-on medium
```

## API

```ts
import { scan, scanSecurity, scanSeo, scanSpeed } from 'siteprobe';

const result = await scanSecurity('https://example.com');
console.log(result.score, result.grade); // 53 'F'
for (const finding of result.findings) {
  console.log(finding.severity, finding.id, finding.remediation);
}
```

Results are plain objects that survive `JSON.stringify`. Every export is typed.

| Export                        | What it does                                                                                                                                                            |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scanSecurity(url, options?)` | Headers, cookies, CORS, HTTP methods, exposed files and admin paths, error pages, page source. Uses the origin of `url`. Resolves to a `SecurityScanResult`.            |
| `scanSeo(url, options?)`      | Title, meta, headings, indexability, canonical, social tags, images, structured data, robots.txt, sitemap, sampled internal links. Resolves to a `SeoScanResult`.       |
| `scanSpeed(url, options?)`    | TTFB, HTML download time and size, compression, caching, redirects, render-blocking assets, images, third parties, sampled CSS and JS. Resolves to a `SpeedScanResult`. |
| `scan(url, options?)`         | Runs several scans. Resolves to `{ url, results, errors }`; a scan that fails lands in `errors` and the others still run.                                               |
| `ScanError`                   | Thrown when a scan can't run. `error.code` is `invalid-url`, `private-host`, `unreachable` or `not-a-page`.                                                             |
| `VERSION`                     | The package version.                                                                                                                                                    |

`url` is a string or a `URL`. A missing scheme means `https://`.

```ts
const report = await scan('https://example.com', { checks: ['security', 'seo'], timeoutMs: 8000 });
console.log(report.results.security?.score, report.results.seo?.metrics.word_count);
console.log(report.errors); // for example { seo: 'The site answered HTTP 403 ...' }
```

### Options

| Option                 | Default                | Meaning                                                                                                                                                                                                  |
| ---------------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `userAgent`            | `siteprobe/<version>`  | The User-Agent header.                                                                                                                                                                                   |
| `timeoutMs`            | per request, 3 to 15 s | Timeout for each request.                                                                                                                                                                                |
| `fetch`                | global `fetch`         | Your own `fetch`, for tests, proxies or custom headers.                                                                                                                                                  |
| `active`               | `true`                 | `false` skips the probes that go beyond ordinary page requests. See [Responsible use](#responsible-use).                                                                                                 |
| `ownHost`              | none                   | The host your scan runs on or behind. Targets on that host or its subdomains skip HSTS, HTTP to HTTPS redirect and compression checks, which a request from inside the same Cloudflare zone can't judge. |
| `allowPrivateHosts`    | `false`                | Allow localhost and private network addresses as the target.                                                                                                                                             |
| `maxRedirects`         | `6`                    | Speed: most redirects to follow.                                                                                                                                                                         |
| `maxLinks`             | `6`                    | SEO: how many distinct internal links to check for broken ones.                                                                                                                                          |
| `maxBodyBytes`         | `5242880` (5 MiB)      | The most bytes to read from any response. A longer body is cut off and the scan adds a `body-truncated` info finding.                                                                                    |
| `maxAssetProbes`       | `10`                   | Speed: how many stylesheets and scripts to download and time (4 stylesheets and 6 scripts by default).                                                                                                   |
| `checks` (`scan` only) | all three              | Which scans to run: any of `'security'`, `'seo'`, `'speed'`.                                                                                                                                             |

### Results

```ts
interface ScanResult {
  target: string; // the origin that was scanned
  scanned_at: string; // ISO 8601
  scan_type: 'security' | 'seo' | 'speed';
  score: number; // 0 to 100
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  summary: { critical; high; medium; low; info; passed; failed; total };
  findings: Finding[]; // most severe first
  passed: Pass[];
  metrics?: SeoMetrics | SpeedMetrics; // SEO and speed scans only
}

interface Finding {
  id: string; // stable, for example 'missing-csp'
  category: string;
  title: string;
  description?: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  evidence: string; // what the scan saw
  remediation: string; // how to fix it
  owasp: string | null;
}
```

The score is the share of scored checks that passed, minus a small penalty (at most 12 points) for critical and high findings. `info` findings are advisory and don't count. Grades: A from 90, B from 80, C from 70, D from 55, otherwise F.

### Cloudflare Workers, Deno, Bun

There is nothing runtime-specific in the code, only `fetch`, `Headers`, `URL` and `TextDecoder`. In a Worker that scans sites on its own zone, set `ownHost` to the Worker's hostname: a Worker's request to its own zone skips the zone's edge settings, so HSTS, the HTTP to HTTPS redirect and compression would look missing.

```ts
import { scanSecurity } from 'siteprobe';

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url).searchParams.get('url') ?? '';
    const result = await scanSecurity(url, { ownHost: new URL(request.url).hostname });
    return Response.json(result);
  },
};
```

## What it checks

**Security**

- Headers: Content-Security-Policy (missing, `unsafe-inline`, `unsafe-eval`), clickjacking protection, HSTS (missing, short max-age, no subdomains), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, COEP.
- Transport: HTTP to HTTPS redirect, mixed content, forms posting to HTTP.
- Cookies: HttpOnly, Secure, SameSite.
- CORS: wildcard with credentials, Origin reflection, wildcard.
- HTTP methods: TRACE, PUT and DELETE advertised in an OPTIONS response.
- Exposed files and admin paths: `.env`, `.git/HEAD`, SQL dumps, `phpinfo.php`, `wp-config.php`, logs, `.DS_Store`, phpMyAdmin, Adminer, `/admin`, `/wp-login.php`. A file only counts if its content looks like the real file, so a site that answers every path with its homepage doesn't trigger them.
- Information leakage: Server and X-Powered-By versions, stack traces, file paths and versions in error pages, the generator meta tag, sensitive paths listed in robots.txt, many email addresses in the source.
- Page source: leaked AWS, OpenAI, private and other server keys, hardcoded passwords, Subresource Integrity, CSRF tokens in POST forms, password autocomplete, inline event handlers, `target="_blank"` without `noopener`, meta refresh redirects.
- Open redirect through common query parameters, `security.txt`, WordPress detection.

**SEO**

- On-page: title and meta description (missing, empty, duplicated, too short or long), legacy meta keywords, H1 and heading order, word count.
- Indexability: `noindex` in meta or `X-Robots-Tag`, `robots.txt` rules that block the page, HTTPS, canonical URL.
- Social: Open Graph and Twitter Card tags.
- Technical: image alt text, `lang`, charset, viewport, JSON-LD, hreflang, semantic landmarks, theme-color, web app manifest.
- Crawling: `robots.txt`, sitemap, a sample of internal links for 404s.

**Speed**

- Server: time to first byte, HTML download time and size, compression, Cache-Control, redirect chain.
- Page: render-blocking scripts and stylesheets, script and stylesheet counts, inline JS and CSS weight, third-party hosts and preconnect, resource hints.
- Images and fonts: lazy loading, width and height, modern formats, `font-display`, favicon.
- A sample of linked CSS and JS: slow, very large, uncompressed or uncached files.

## Limits

- It reads the HTML the server sends and runs no JavaScript. A page that builds its content in the browser will look thin to it, as it does to many crawlers. That is by design, but it means client-rendered sites get SEO findings a browser-based tool would not give.
- The speed scan does not measure Core Web Vitals (LCP, CLS, INP). It measures what `fetch` can see: timings from wherever the scan runs, sizes, headers and markup. Timings include your own network and are one sample, not a median.
- It looks at one page. The security scan uses the origin of the URL, SEO and speed use the exact URL. Broken-link and asset checks are samples (6 links and 10 assets by default).
- Checks are heuristics tuned to avoid false alarms, so they will miss some real problems and occasionally flag a harmless one. It is not a vulnerability scanner or a penetration test, and it does not check TLS certificates, DNS or email security.
- Firewall and bot-protection pages are not scored. When a site answers with an error page or a block page, the scan throws a `ScanError` with `code: 'not-a-page'` rather than grade the block page.
- Compression is judged from `Content-Encoding`. Where the header is missing, the speed scan asks the host for `/cdn-cgi/trace` to tell Cloudflare-fronted sites (compressed at the edge, after the request) from the rest. With `active: false` it makes no judgement.
- Redirects are followed. The private-address check applies to the URL you pass in, not to where a redirect leads. If you run siteprobe on a server and accept URLs from untrusted users, add your own network-level protection against requests to internal addresses.
- Response bodies are read up to `maxBodyBytes` (5 MiB by default, `--max-body` in the CLI). A longer body is cut off at the cap, the rest is never downloaded, and the scan adds an info finding, `body-truncated`. Checks then see only the part that was read, so a pass on a cut-off page covers that part only. The speed scan counts a cut-off page as at least the cap, so `huge-html` still fires. Small probes (sensitive files, `security.txt`, sitemaps) read at most 64 KB.

## Responsible use

Scan only sites you own or are allowed to test. By default siteprobe sends a few probes beyond ordinary page requests: an `OPTIONS` request, a request with a made-up `Origin` header, redirect parameters on the home page, and requests for well-known sensitive file and admin paths (`/.env`, `/admin` and so on). Some of those can trip alarms on a site you don't control.

`active: false` (`--no-active` in the CLI) sends only ordinary GET requests for the page, its linked files, and `robots.txt`, `sitemap.xml` and `security.txt`, plus one request for a page that doesn't exist to read the error page. The checks that need a probe are skipped, and are left out of the passed list instead of being reported as passed.

## License

MIT © Saimul Islam
