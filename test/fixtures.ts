import type { IncomingMessage } from 'node:http';
import { html, serve, type Fixture, type Reply } from './server.ts';

const words = 'Plain words about an ordinary page with some honest text in it. '.repeat(30);

/** Every response header a hardened site sends. */
export const goodHeaders = {
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'cross-origin-embedder-policy': 'require-corp',
  'cache-control': 'public, max-age=300',
};

/** A page with all the SEO basics in place. */
export const goodPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>A tidy example page with a sensible title</title>
<meta name="description" content="A tidy example page that explains in about one hundred and fifty characters what it is for, so searchers know.">
<link rel="canonical" href="/">
<link rel="icon" href="/favicon.ico">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#ffffff">
<meta property="og:title" content="Tidy">
<meta property="og:description" content="Tidy page">
<meta property="og:image" content="/og.png">
<meta property="og:url" content="/">
<meta property="og:locale" content="en_US">
<meta name="twitter:card" content="summary_large_image">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite"}</script>
</head>
<body>
<main>
<h1>Tidy page</h1>
<h2>Section</h2>
<p>${words}</p>
<img src="/logo.svg" alt="Logo" width="40" height="40">
</main>
</body>
</html>`;

/** A site with every security header, a security.txt, and nothing to find. */
export function secureSite(): Promise<Fixture> {
  return serve({
    '/': { ...html(goodHeaders), body: goodPage, gzip: true },
    '/.well-known/security.txt': {
      headers: { 'content-type': 'text/plain' },
      body: 'Contact: mailto:security@example.com\n',
    },
    '/robots.txt': {
      headers: { 'content-type': 'text/plain' },
      body: 'User-agent: *\nAllow: /\nSitemap: /sitemap.xml\n',
    },
    '/sitemap.xml': { headers: { 'content-type': 'application/xml' }, body: '<urlset></urlset>' },
    '/favicon.ico': { body: 'x' },
    '/logo.svg': { body: '<svg/>' },
    '*': { status: 404, ...html(), body: '<html><head><title>Not found</title></head><body>Not found</body></html>' },
  });
}

// Built at runtime so no complete key-shaped string sits in the source for secret scanners to find.
const fakeAwsKey = 'AKIA' + 'ABCDEFGHIJKLMNOP';

const leakyPage = `<!doctype html>
<html>
<head>
<title>Shop</title>
<meta name="generator" content="WordPress 6.5">
<script src="https://cdn.example.net/lib.js"></script>
</head>
<body onload="start()">
<a href="https://other.example.net/" target="_blank">Elsewhere</a>
<form method="post" action="/subscribe"><input type="email" name="email"></form>
<script>var awsKey = "${fakeAwsKey}";</script>
<p>wp-content</p>
</body>
</html>`;

/** A site with weak headers, leaky responses and every active probe answered badly. */
export function weakSite(): Promise<Fixture> {
  const routes: Record<string, Reply | ((req: IncomingMessage) => Reply | undefined)> = {
    '/': (req): Reply => {
      const url = new URL(req.url ?? '/', 'http://x');
      const redirect = url.searchParams.get('url');
      if (redirect) return { status: 302, headers: { location: redirect } };
      if (req.method === 'OPTIONS')
        return { status: 204, headers: { allow: 'GET, HEAD, OPTIONS, TRACE, PUT, DELETE' } };
      const origin = req.headers.origin;
      return {
        ...html({
          server: 'nginx/1.18.0',
          'x-powered-by': 'Express',
          'set-cookie': ['sid=abc123; Path=/'],
          'content-security-policy': "default-src 'self' 'unsafe-inline'",
          ...(origin ? { 'access-control-allow-origin': String(origin) } : {}),
        }),
        body: leakyPage,
      };
    },
    '/.env': { headers: { 'content-type': 'text/plain' }, body: 'DB_PASSWORD=' + 'hunter2' + '\nAPP_KEY=base64:abc\n' },
    '/admin': {
      ...html(),
      body: '<html><head><title>Admin Login</title></head><body><input type="password"></body></html>',
    },
    '*': {
      status: 500,
      ...html(),
      body: '<html><body><pre>Traceback (most recent call last)\n  File "/var/www/app/main.py", line 3</pre></body></html>',
    },
  };
  return serve(routes);
}

/** Answers every path with the same page, the way many single-page apps do. */
export function catchAllSite(): Promise<Fixture> {
  return serve({
    '*': { ...html(goodHeaders), body: '<html lang="en"><head><title>App</title></head><body>app</body></html>' },
  });
}

/** A page with the common SEO mistakes. */
export const badPage = `<html>
<head>
<meta name="robots" content="noindex">
<title>Hi</title>
</head>
<body>
<h1>One</h1>
<h1>Two</h1>
<img src="/a.png">
<img src="/b.png">
<a href="/gone">Gone</a>
<p>Very little text.</p>
</body>
</html>`;
