# SENTINEL Next.js dashboard

This is the Next.js App Router dashboard under active development.

## Local development

Start the API and PostgreSQL stack, then run:

```sh
npm install
npm run dev
```

The dashboard is served at `http://127.0.0.1:3000` in standalone development. It proxies `/api/*` and `/healthz` to `SENTINEL_API_INTERNAL_URL` (default `http://sentinel-api:8080`).

## Compose

The Compose service is published at `http://127.0.0.1:3001`. The API provider credentials remain in the API container; the browser never receives provider keys.

The current dashboard includes project, finding, detection and event views plus a bounded AI review form. SSO, organization membership enforcement, remediation management UI, notifications and audit export UI remain future frontend work.
