# iOS license client

This is a dependency-free Swift Package for iOS 15+. Add the package directory to Xcode or copy `Sources/WorkersLicenseClient` into your app. It uses CryptoKit to verify Ed25519 signatures and Keychain (`AfterFirstUnlockThisDeviceOnly`) for the token and random per-install ID.

```swift
let client = LicenseClient(configuration: try LicenseConfiguration(
  serverURL: URL(string: "https://licenses.example.com")!, product: "my-app", productId: "<product UUID from the admin catalog>",
  issuer: "https://licenses.example.com", audience: "my-app-clients",
  publicKeySPKIBase64: "<LICENSE_SIGNING_PUBLIC_KEY_SPKI only>"))
let result = try await client.activate(licenseKey: enteredKey, appVersion: "1.2.0")
```

Keep `enteredKey` in memory only. Call `currentClaims()` at launch and use only returned signed entitlements; revalidate by the server's `revalidateAfterDays` interval. If `offlineValidUntil` has passed, show a reconnect state.

The public SPKI key is intentionally the only key shipped to the app. Never ship `LICENSE_SIGNING_PRIVATE_KEY_PKCS8`, HMAC secrets, `ADMIN_API_TOKEN`, provider credentials, or a stored license key. Keychain items are device-only, so make the reactivation/recovery UX clear when a customer changes devices.
