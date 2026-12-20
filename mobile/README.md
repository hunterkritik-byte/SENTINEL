# SENTINEL Native

Standalone Expo / React Native application workspace for iOS and Android. It intentionally lives at the repository root in `mobile/`, separate from the web dashboard under `apps/web/`.

## Development

```sh
cd mobile
npm install
npm run start
```

Use Expo Go or a local simulator. For a physical phone, configure an API URL reachable over the local network rather than 127.0.0.1.

## Current scope

- Native project overview screen backed by the existing API.
- Development bearer token stored using Expo SecureStore.
- No browser localStorage token persistence.

This is a development starter, not a production mobile release. Native Authorization Code + PKCE, OIDC callback/deep-link handling, MFA, refresh/revocation, app attestation, push notifications, app signing and store release remain incomplete. Use development credentials only.