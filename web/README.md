# SENTINEL Web

Responsive React + TypeScript dashboard for local SENTINEL deployments.

## Development

Start the API on `127.0.0.1:8080`, then:

```sh
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. The Vite development proxy forwards `/api` and `/healthz` to the local API.

Paste a viewer or analyst bearer token at the sign-in screen. The token is held in component memory only and is not written to localStorage or sessionStorage.

## Container

The Compose stack builds this frontend and serves it on `http://127.0.0.1:3000`. Nginx proxies only the fixed `/api/` and `/healthz` paths to the internal SENTINEL API service. Use a TLS-terminating trusted reverse proxy before any non-local deployment.

This is a responsive installable-style web experience, not a native iOS/Android application. SSO, MFA, per-user sessions, and project-level membership are not implemented.
