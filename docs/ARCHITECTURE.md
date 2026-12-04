# Architecture

## Runtime

React client → same-origin `POST /api/scan` → bounded scanner modules → GitHub / OSV / Cloudflare DNS / public target.

The app uses the Next App Router API through Vinext, Vite, and Cloudflare Workers. The checked-in Sites integration builds `dist/server/index.js` and browser assets. No database, OAuth token, model key, or paid API is required.

## Scan modes

### Repository

1. Normalize a public `owner/repository` or canonical github.com URL.
2. Resolve the current default-branch commit through the GitHub commits API.
3. Fetch that commit's recursive tree, with a 2 MB response bound.
4. Prioritize supported dependency files, sensitive configuration, authentication/API files, then other source. Ignore vendor/build folders and symlinks. Select at most 18 files, 750 KB each and 2 MB combined using GitHub's byte metadata.
5. Read raw files at the immutable commit. No install, clone hooks, shell commands, or execution.
6. Run source heuristics and extract exact package versions. Query OSV.

The public beta uses two GitHub API calls per repository scan, plus raw file reads. Anonymous GitHub quotas are shared at the hosting egress. If tree discovery fails, the scanner reads 18 known root/configuration paths through raw.githubusercontent.com. These fallback reads use a resolved commit if available, otherwise HEAD; coverage explicitly warns that HEAD can change during the scan. Missing common paths are not treated as vulnerabilities. Lockfile upload remains available. Monorepos are sampled, not exhaustively scanned. A very large tree can be rejected instead of returning a misleading result.

### Lockfile

Accept npm lockfile v1/v2/v3 or pinned Python requirements. Deduplicate ecosystem/name/version triples and query the first 200. npm workspaces and non-registry resolved sources are not treated as registry packages. Python environment markers are not evaluated and ranges are skipped. No package installation is performed.

OSV batch matching returns advisory IDs. At most ten unique advisory records are enriched, distributed across packages. Each affected package is one finding. Detail lookup failure leaves advisory links intact. No guessed severity is assigned; unavailable severity is explicitly unscored. Fixed versions are hints from non-Git OSV ranges, not a promise that any one version fixes every advisory.

### Website

Validate URL and DNS → GET with manual redirects → cancel body → analyze final 2xx response headers. At most four target requests (three redirects). Non-2xx responses produce an error rather than a clean assessment. No crawling, browser execution, port scanning, login, payload injection, or certificate/cipher probing.

See SECURITY.md for the DNS preflight/connection-pinning limitation.

## Report model

Reports contain an ID, timestamp, kind, target, findings, checks, warnings, coverage, and elapsed time. Findings include severity, confidence, evidence, impact, remediation, and source/advisory links. Checks have `passed`, `attention`, or `skipped` status. No aggregate security score or secure/insecure certificate is generated.

## Files

- `app/page.tsx`: scanner, reports, filtering, history, exports, scope/privacy views.
- `app/api/scan/route.ts`: same-origin validation, request cap, best-effort rate limiting, response contract.
- `lib/scanner/core.mjs`: input validation, response limits, DNS/public address checks.
- `lib/scanner/dependencies.mjs`: package extraction and OSV matching.
- `lib/scanner/source.mjs`: auditable source patterns.
- `lib/scanner/website.mjs`: passive header analysis.
- `worker/index.ts`: framework handler and production security headers.
- `tests/scanner.test.mjs`: deterministic safety and functional tests with mocked upstreams.

## Deliberate non-goals for v1

Private GitHub App integration; data-flow/reachability analysis; authenticated DAST; exploitation; automated remediation PRs; scheduled scans; team accounts; durable reports; billing; a distributed quota system. These are not simulated by the UI.
