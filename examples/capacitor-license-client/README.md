# Capacitor license client

Copy `src/index.ts` into your Capacitor app. It uses no server-side secret: configure only the public SPKI signing key, issuer, audience, product slug and immutable product UUID, and HTTPS server URL.

Provide a `SecureStore` backed by a maintained native secure-storage plugin (Keychain on iOS and Android Keystore on Android). **Do not implement it with `@capacitor/preferences`, `localStorage`, or IndexedDB**: those are not secure stores. The client intentionally has no default store so an insecure fallback cannot happen accidentally.

```ts
const client = new LicenseClient({
  serverUrl: "https://licenses.example.com",
  product: "my-app", productId: "<product UUID from the admin catalog>",
  issuer: "https://licenses.example.com",
  audience: "my-app-clients",
  publicKeySpkiBase64: "<LICENSE_SIGNING_PUBLIC_KEY_SPKI only>",
}, nativeSecureStore);

// Keep this in memory only while the customer enters it; activate() never persists it.
const result = await client.activate(enteredLicenseKey, { platform: "capacitor", appVersion: "1.2.0" });
if (result.claims.entitlements.includes("pro")) enableProFeatures();
```

Call `currentClaims()` at startup. Revalidate online at or before `revalidateAfterDays`; when offline validity has elapsed, show a reconnect state rather than granting features. Call `deactivate()` before a user signs out or transfers a device.

Never place `LICENSE_SIGNING_PRIVATE_KEY_PKCS8`, `ADMIN_API_TOKEN`, HMAC secrets, payment credentials, or a license key in Capacitor configuration, source, analytics, or logs.
