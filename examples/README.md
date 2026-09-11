# Mobile client examples

These are deliberately small, copyable client libraries for this server's public licensing API:

| Platform | Directory | Test command |
| --- | --- | --- |
| Android (Kotlin, API 28+) | [`android-license-client`](android-license-client) | `gradle :license-client:test` |
| iOS (Swift Package, iOS 13+) | [`ios-license-client`](ios-license-client) | `swift test` |
| Capacitor (TypeScript) | [`capacitor-license-client`](capacitor-license-client) | `npm test` from this repository |

Every client follows the same security boundary:

* Ship only `LICENSE_SIGNING_PUBLIC_KEY_SPKI`, the server URL, issuer, audience, and product slug. The SPKI public key is not a secret.
* Do **not** ship or request `LICENSE_SIGNING_PRIVATE_KEY_PKCS8`, `ADMIN_API_TOKEN`, HMAC secrets, payment-provider credentials, or any server environment file.
* Generate one random opaque ID per app installation and store it in secure platform storage. Do not fingerprint hardware, accounts, MAC addresses, or serial numbers.
* Keep an entered license key in memory just long enough to call activation. The examples store the signed activation token, never the key.
* Verify the original JWS `header.payload` bytes with Ed25519 before decoding claims; check issuer, audience, product, device ID, expiry (when present), and `offlineValidUntil`.

Call online revalidation by the returned `revalidateAfterDays` interval and replace the saved token only after signature verification succeeds. An expired offline window should yield a reconnect state, not a bypass. Deactivate before a user signs out or transfers a device.
