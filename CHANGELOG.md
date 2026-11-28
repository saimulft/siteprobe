# Changelog

## 0.1.2

- The README is now a visual tour: a picture of the package at work, the guide, npm, GitHub and changelog links, and a See it work section. No code changes.

## 0.1.1

- Clearer npm description and keywords, and a homepage with a guide, examples and FAQ: https://oss.saimulislam.com/siteprobe/
- The `bin` path is written as `dist/cli.js`, the form npm expects, so publishing no longer warns.

## 0.1.0

Initial release.

- Security, SEO and speed scans from one `fetch`-only library with no dependencies, for Node 20+, Cloudflare Workers, Deno and Bun.
- Each scan returns a 0 to 100 score, a letter grade, findings with severity, evidence and a fix hint, and the checks that passed.
- `scanSecurity`, `scanSeo`, `scanSpeed` and `scan`, with options for `userAgent`, `timeoutMs`, an injectable `fetch`, `active`, `ownHost`, `allowPrivateHosts` and `maxBodyBytes` (5 MiB read cap).
- `siteprobe` command line tool with `--only`, `--json`, `--fail-on`, `--no-active` and `--timeout`, and exit codes for CI.
- `active: false` / `--no-active` limits the scan to ordinary GET requests.
