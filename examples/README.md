# Mobile client examples

These are deliberately small, copyable client libraries for this server's public licensing API:

| Platform | Directory | Test command |
| --- | --- | --- |
| Android (Kotlin, API 33+) | [`android-license-client`](android-license-client) | `gradle :license-client:test` |
| iOS (Swift Package, iOS 15+) | [`ios-license-client`](ios-license-client) | `swift test` |
| Capacitor (TypeScript) | [`capacitor-license-client`](capacitor-license-client) | `npm test` from this repository |

Every client follows the same security boundary:

* Ship only `LICENSE_SIGNING_PUBLIC_KEY_SPKI`, the server URL, issuer, audience, product slug, and immutable product UUID. The SPKI public key is not a secret.
* Do **not** ship or request `LICENSE_SIGNING_PRIVATE_KEY_PKCS8`, `ADMIN_API_TOKEN`, HMAC secrets, payment-provider credentials, or any server environment file.
* Generate one random opaque ID per app installation and store it in secure platform storage. Do not fingerprint hardware, accounts, MAC addresses, or serial numbers.
* Keep an entered license key in memory just long enough to call activation. The examples store the signed activation token, never the key.
* Verify the original JWS `header.payload` bytes with Ed25519 before decoding claims; check issuer, audience, product, device ID, expiry (when present), and `offlineValidUntil`.

Call online revalidation by the returned `revalidateAfterDays` interval and replace the saved token only after signature verification succeeds. An expired offline window should yield a reconnect state, not a bypass. Deactivate before a user signs out or transfers a device.

## Hardened integration contract

`product` is the URL/API-facing product **slug**; `productId` is the immutable **UUID** in signed claims. Both are public configuration. Do not disable product verification to work around this distinction.

The default transports reject redirects, enforce HTTPS, use timeouts, and cap responses at 64 KiB. Custom transports must preserve these properties. The clients clear cached access after explicit revocation/suspension/expiry/device rejection, but retain it on a network failure for the signed offline window. Call client mutations serially (activation, refresh, deactivation); do not race a refresh against sign-out. Secure storage must be private to this app/product.

Android's built-in Ed25519 implementation requires API 33+, not API 28. To support older Android, integrate and test a maintained cryptographic provider; never fall back to decoding without verification. The Swift streaming transport requires iOS 15+/macOS 12+. Native examples need their platform toolchains for testing; Node tests alone do not establish native compatibility.

Revalidate at the earlier of `revalidateAfterDays` and token offline/paid expiry. Use jitter and exponential backoff; honor HTTP 429 `Retry-After`. Never revalidate on each rendered frame or retry in a tight loop. Zero grace means online-only and these offline-oriented examples deliberately fail closed; adapt your app's online authorization flow instead of skipping date checks.
