# Setup and deployment

## Local development

Requirements: Node.js 22.13+ (Node 24 LTS recommended), npm, and outbound HTTPS access. No secrets are needed.

```sh
git clone https://github.com/Jameslovecs/launchlens-security.git
cd launchlens-security
npm ci
npm run dev
```

Open the URL printed by the server, normally `http://localhost:5173`. The local Sites preview identity is development-only; the public application requires no sign-in and does not call connected apps.

```sh
npm test
npm run typecheck
npm audit --audit-level=moderate
npm run build
npm start
```

`npm start` uses the generated Worker configuration and the local Wrangler runtime. Keep all dev servers bound to localhost. Do not host a public scanner from a network with access to internal services; see SECURITY.md.

## Public hosting

The official demo is hosted on Sites:

https://launchlens-security.jamesbonds520.chatgpt.site

The checked-in `.openai/hosting.json` identifies the owner's Site. It is not a credential. Forks should create their own Site and replace `project_id`, rather than trying to deploy to this ID. Preserve the `sites()` Vite integration and use the Sites source/save/deploy workflow. Keep source access tokens in memory and pass them through the workflow's hidden stdin; never commit them.

The build emits a Cloudflare Worker module and assets. For other Cloudflare hosting, configure a Worker project in your own account, inspect the generated `dist/server/wrangler.json`, and adapt the build's asset/service bindings to your deployment. This alternative path has not been end-to-end verified; the supported launch deployment is the Sites URL above.

No paid APIs, subscriptions, databases, or storage services are required by this release. Hosting and upstream free-tier limits still apply. Do not enable a paid plan without the owner's approval.

## API

`GET /api/scan` returns service metadata. `POST /api/scan` accepts JSON up to 900 KB. Browser requests must be same-origin and every scan must include `authorized: true`.

```json
{"kind":"repository","target":"https://github.com/owner/repository","authorized":true}
```

```json
{"kind":"website","target":"https://your-public-site.example","authorized":true}
```

```json
{"kind":"lockfile","filename":"requirements.txt","content":"requests==2.19.0\n","authorized":true}
```

The final example intentionally uses an outdated version for a test; do not install it. Public visitors can use **Try a demo scan** without providing any data.

Errors return `{ "error": "..." }` with an appropriate HTTP status. Partial upstream failures appear in `warnings` and skipped `checks`. Treat these as incomplete coverage, not a pass. Quotas are best-effort per isolate: eight requests per client per ten minutes. The browser retains at most eight reports locally.

## Troubleshooting

- **GitHub allowance exhausted:** a common-path fallback runs automatically, with narrower coverage stated in the report. Upload a lockfile if no common files are readable. No token is required or accepted by the public interface.
- **No supported files:** the repo may contain a language or manifest format outside v1 coverage. Consult the report's scope.
- **OSV unavailable:** dependency checks are skipped, with an explicit warning. Retry later.
- **Target HTTP 403/429:** the target may block automated requests. No security verdict is generated for the error page.
- **Unsafe redirect / private DNS:** the scanner deliberately rejects the target. Do not bypass the validation.
- **Large inputs:** use a smaller lockfile or a local full-repository tool such as OSV-Scanner for complete coverage.

## Maintenance

GitHub Actions runs tests, type checking, an npm audit, and a production build. Dependabot proposes weekly npm and GitHub Actions updates. Review and test updates before merging. Never add `.env`, `.dev.vars`, PEM keys, access tokens, real target reports, or uploaded user files to version control.
