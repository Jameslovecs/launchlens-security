# Security policy

LaunchLens is a bounded, passive scanner. It is not an exploit framework or a security certification. Only scan targets you own or have permission to assess.

## Reporting a vulnerability in LaunchLens

Use [GitHub private vulnerability reporting](https://github.com/Jameslovecs/launchlens-security/security/advisories/new). Do not publish credentials, private target data, or a working attack against third-party infrastructure in a public issue. If private reporting is unavailable, open an issue requesting a private contact without disclosing exploit details.

## Threat model and implemented controls

- User-supplied code is never executed; uploaded dependency files are parsed as data.
- Input bodies, upstream response sizes, file counts, dependency counts, redirect counts, and upstream request durations are bounded.
- Website inputs require HTTP(S) public DNS hostnames, default ports, and no embedded credentials, query strings, or fragments. IPv4/IPv6 literals, common internal names, and unsafe redirects are rejected.
- Cloudflare DNS-over-HTTPS resolves A and AAAA records before each website request. Any private or reserved address causes rejection. Redirects are followed manually, with validation at every hop.
- No cookies, authorization headers, or user credentials are forwarded to targets. Website response bodies are canceled; only response headers are analyzed.
- GitHub source reads are pinned to the commit used for the tree inventory when available. If discovery fails, a bounded common-path fallback uses the resolved commit or unpinned HEAD, explicitly identified in the report. Only official GitHub/raw GitHub and OSV endpoints are used for source/dependency scans.
- Credential-like values and cookie names/values are omitted from findings. Matched secrets are never validated against a provider.
- Cross-origin browser API requests are rejected. Eight requests per client IP per ten minutes are allowed **per isolate**, with bounded in-memory accounting. This is best-effort abuse friction, not a distributed quota or billing control.
- Production response headers include HSTS, framing denial, nosniff, referrer policy, and a CSP. The CSP currently permits inline scripts/styles for framework hydration; it is not a nonce-based strict CSP.

## Important deployment limitations

DNS preflight is **not connection-level IP pinning**. The target hostname is resolved again by the hosting network for fetch; malicious DNS changes can create a time-of-check/time-of-use gap. Keep the scanner in a public-only, isolated egress environment with no intranet routes or instance credentials. Do not expose a self-hosted copy from a privileged corporate network. A hardened egress proxy with connection-level address enforcement is required before broader enterprise use.

Rate limiting is local to a Worker isolate and resets with restarts. Before a large public launch, add an authoritative shared rate limiter, concurrency/usage controls, monitoring, and optionally a challenge. The current public beta has no service-level guarantee and shared upstream quotas can be exhausted.

The scanner cannot establish runtime reachability or authorization correctness. Source rules are regex heuristics and can produce false positives and false negatives. OSV matches can overlap across advisory IDs; displayed record counts are not counts of distinct underlying vulnerabilities. Only a bounded subset of advisory details is fetched; severity may be missing or incomplete. Always read linked advisories.

## Data handling

Source and uploads are processed in memory. No application database or report-sharing service is used. Up to eight reports are saved locally in the browser. OSV receives package names and exact versions; GitHub receives repository requests; Cloudflare DNS receives target hostnames; target servers receive ordinary GET requests. Hosting and upstream providers may retain operational metadata. Do not upload credentials or confidential package names.

## Version support

Only the latest main branch is maintained. Automated CI runs tests, type checking, build, and dependency audit. Review dependency updates before deploying; never use `npm audit fix --force` blindly.
