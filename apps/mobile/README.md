# SENTINEL Mobile

Expo/React Native starter for iOS and Android.

## Local development

```sh
cd apps/mobile
npm install
npm run start
```

Use Expo Go or a local simulator. Set the API base URL to an address reachable from the device (for a physical phone, do not use 127.0.0.1; use your development machine's LAN address).

## Current scope

- Native project overview screen.
- API connection using the existing Go API.
- Development bearer token stored using Expo SecureStore.
- No browser/localStorage token persistence.

This is an initial native client shell, not a production mobile release. The current Go OIDC callback is browser-cookie based; native Authorization Code + PKCE with a public client, native callback/deep-link handling, refresh/revocation, device attestation, push notifications, app signing, and store release workflows remain future work. Use development credentials only.
