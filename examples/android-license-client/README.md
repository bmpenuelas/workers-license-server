# Android license client

`license-client` is a tiny Android library example (Kotlin, minSdk 33) with copyable source and JVM tests. It verifies the server's Ed25519 token locally before enabling any entitlement and uses Keystore-backed encrypted preferences for the device ID and token.

1. Copy the module or `LicenseClient.kt` into your app. `HttpUrlConnectionLicenseTransport` is ready to use; alternatively inject your approved `LicenseHttpTransport` implementation.
2. Configure `LicenseConfiguration` with the **public** `LICENSE_SIGNING_PUBLIC_KEY_SPKI`, product slug and immutable product UUID, issuer, audience, and HTTPS server URL.
3. Call `activate(enteredKey)` from a background coroutine. The client never writes the license key to storage.
4. At startup call `currentClaims()`, and revalidate online no later than `revalidateAfterDays`. Use only its signed entitlements.

The manifest disables Auto Backup so the encrypted preference file and per-install ID are not copied to another device. If your host app already controls backup rules, add equivalent exclusions. Never include the private signing key, admin token, HMAC secrets, payment credentials, or customer license key in resources, BuildConfig, logs, or analytics.
