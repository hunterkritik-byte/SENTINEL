
# SENTINEL Native

Standalone Expo / React Native iOS and Android application workspace.

## Development

```sh
cd mobile
npm install
npm run start
```

Configure the SENTINEL API URL, OIDC issuer, and native public client ID in the app. Register `sentinel://oauthredirect` as the native redirect URI at the identity provider. The API must have `SENTINEL_OIDC_MOBILE_CLIENT_ID` set to the same client ID.

## Security model

- Authorization Code + PKCE; no embedded client secret.
- One-time API-issued state and nonce; server verifies issuer, audience, signature, expiry, nonce, verified email, and MFA assurance.
- Opaque SENTINEL session token stored with Expo SecureStore (iOS Keychain / Android Keystore).
- API re-checks organization membership and project roles on every request.
- Sign-out revokes the server-side session and clears device storage.

## Remaining release work

This is a functional native authentication/API client foundation, not a signed app-store release. Before production distribution, configure provider-specific native redirect/associated-domain settings, privacy disclosures, app signing, release builds, secure transport/pinning policy as appropriate, device attestation policy, push notifications, accessibility/localization and store review. Run provider integration tests on physical iOS and Android devices.


## Android CI build

The repository workflow `.github/workflows/android-apk.yml` type-checks this Expo app, generates the native Android project with Expo Prebuild, and builds a debug APK with Gradle on GitHub-hosted Ubuntu runners.

After a successful workflow run, download the `sentinel-android-debug-apk` artifact from the Actions run page. This is a debug APK intended for testing, not a Play Store-signed release.
