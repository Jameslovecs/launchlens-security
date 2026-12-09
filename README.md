# LaunchLens

**Evidence-first security checks before you ship.**

[Try the public app](https://launchlens-security.jamesbonds520.chatgpt.site) · [Setup](docs/SETUP.md) · [Architecture](docs/ARCHITECTURE.md) · [Security policy](SECURITY.md)

LaunchLens is a working, free public beta for developers who want a practical first security review. No signup, token, credit card, or paid AI API is required. Use **Run sample scan** for a real OSV lookup against intentionally outdated example dependencies.

## What works

- **Public GitHub repositories:** inspect a prioritized sample of source/configuration files at a pinned commit when tree discovery is available, flag risky patterns, and audit supported dependency files.
- **Public websites:** inspect HTTPS, HSTS, CSP, framing protection, MIME sniffing, referrer policy, cookie attributes, and public CORS using bounded passive requests.
- **Dependency files:** upload npm package-lock.json / npm-shrinkwrap.json or exact Python requirements pins and check them against OSV.
- **Actionable reports:** evidence, confidence labels, remediation, source/advisory links, severity filtering, search, and explicit coverage limits.
- **Local history and exports:** eight browser-local reports, Markdown/JSON downloads, and one-click history deletion.

## Quick start

```sh
npm ci
npm run dev
```

Node.js 22.13+ is required. No environment secrets are needed. See [setup instructions](docs/SETUP.md) for testing, production builds, API examples, deployment, and troubleshooting.

```sh
npm test
npm run typecheck
npm audit --audit-level=moderate
npm run build
```

## Boundaries matter

This is **not a penetration test or security certification**. Source rules are heuristics, version matches do not establish runtime exploitability, and missing headers do not prove an exploitable application vulnerability. Findings are not auto-applied.

If the shared GitHub API allowance is exhausted, repository scans fall back to 18 common paths on HEAD; the report explicitly identifies this narrower, unpinned coverage. A repo scan checks up to 18 prioritized files (750 KB each, 2 MB combined). Dependency checks cover up to 200 unique exact versions. Up to ten advisory records are enriched; all matched packages retain advisory links. Website scans inspect a single URL and at most three redirects. Upstream errors and truncation are reported rather than silently treated as a pass.

Private repos, unsupported lockfiles, full-codebase/data-flow analysis, authenticated routes, cloud/IAM analysis, exploit validation, automated PRs, scheduled scans, billing, and team accounts are **not implemented**. This release is intentionally small enough to understand and audit.

Reports distinguish **partial coverage** from findings. Fallback discovery, caps, unreadable files, unsupported dependency entries, unavailable checks, or incomplete advisory metadata produce a prominent **Partial scan** summary, including when zero findings are returned. Dependency counts show checked versus discovered versions. API/JSON reports include `coverage.status`, `coverage.reasons`, and per-check coverage; Markdown exports use the same status. Previously saved browser reports are reclassified when opened. A completed bounded check is still not a full security assessment.

Only review authorized targets. Public/private-address validation and DNS preflight reduce SSRF risk but do not pin the connection to a resolved IP. Deploy only in an isolated public-egress environment. Per-isolate rate limits are best-effort, not a distributed abuse-control system. Read [SECURITY.md](SECURITY.md) before self-hosting.

## Data and cost

Source and uploads are processed in memory and are not intentionally stored server-side. OSV receives package names/versions. GitHub receives repository requests. Cloudflare DNS receives target hostnames, and websites receive ordinary GET requests. Reports are stored only in this browser unless exported. Upstream and hosting providers may retain operational metadata.

The official app uses Sites hosting and public APIs. No paid service has been enabled. Shared GitHub allowances and hosting limits can restrict availability; lockfile upload provides an alternative when repository lookups are limited.

## Stack

React · Next App Router via Vinext · Vite · Cloudflare Workers/Sites · OSV API · GitHub REST/raw content · Node test runner.

App code is MIT licensed. Retained framework tooling includes its accompanying third-party license notices.
