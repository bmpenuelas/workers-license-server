# Client integration

## First activation

Ask for the license key and invoke `POST /api/v1/licenses/activate` over HTTPS with the product slug and a random, persistent **per-install** `deviceId`. Store the returned activation token and its `offlineValidUntil` in platform secure storage. Do not make hardware fingerprints, MAC addresses, usernames, or serial numbers your device ID; they are privacy-invasive and unreliable.

Keep the key only if you need a future activation; the signed token is the normal runtime credential. Treat device binding as a deterrent to casual sharing, not as unbreakable DRM.

## Each launch and offline behavior

1. Parse the three token segments and verify the Ed25519 signature using the shipped SPKI public key.
2. Check `version`, expected issuer/audience, product ID, the stored device ID, `expiresAt` when it is present, and `offlineValidUntil`.
3. Enable exactly the signed `entitlements`; never accept local user-edited entitlement settings.
4. Revalidate online no later than the response's `revalidateAfterDays`, replacing the local token with the returned one.

If offline validation has elapsed, present a retry/reconnect state rather than silently treating a valid paid user as permanently unlicensed. On expiry, explain renewal; on revocation/suspension, explain that access was disabled and provide support contact details. For an activation-limit denial, offer a device-management/deactivation route, not a cryptic error.

## Token verification format

The token is JWS compact serialization with a JSON header `{ "alg":"EdDSA", "typ":"JWT", "kid":"default" }`. Verify the original ASCII `header.payload` bytes with Ed25519; do not decode/re-encode JSON before verification. The public key is base64 SPKI DER. Reject anything but `EdDSA` and a known `kid`. Server verification is repeated during revalidation.

## macOS / Swift guidance

* Generate `deviceId` with `UUID().uuidString` on first launch and save it in the Keychain. A Keychain item normally survives app relaunches; describe your chosen accessibility class and recovery UX.
* Save the token in the Keychain, not `UserDefaults`. Use `URLSession` with HTTPS and a small timeout/backoff strategy.
* Use `CryptoKit` where your deployment target supports Ed25519 (for example `Curve25519.Signing.PublicKey(rawRepresentation:)` after extracting raw public bytes from the SPKI wrapper). Verify `signature` over the literal UTF-8 `header.payload`. If using a DER parser/library, make it small and audited; never implement Ed25519 yourself.
* Decode claims only **after** verification, then compare product/device/issuer/audience and dates. Retain the last good token for the configured offline period.

## Deactivation and replacement

The normal deactivate call requires the signed activation token and matching device ID, so an attacker cannot deactivate a predictable activation ID. On a new machine, activate with the existing key; if at the activation limit, let the user deactivate an old installation or request support. License replacement is an admin operation: replace secure storage only after a successful fresh activation.

## Copyable mobile clients

Working, tested integration examples are included for [Android](../examples/android-license-client), [iOS](../examples/ios-license-client), and [Capacitor](../examples/capacitor-license-client). They use platform secure storage, do not persist the entered license key, and deliberately accept only the SPKI **public** key in client configuration. See the [examples overview](../examples/README.md) for the explicit secret boundary and test commands.

## Security update (2026-09)

Copyable clients now require **both** `product` (slug for activation) and `productId` (immutable UUID for signed-claim verification). Revalidation always checks server-side license/device state, including an activation generation; old tokens cannot control a device after deactivation and reactivation. Previously issued tokens without a generation are accepted only as generation 1.

Offline-expired but authentic tokens may be sent to `/validate` to reconnect. This does not grant offline access: the server re-checks the current database state before issuing a replacement. Server revocation cannot retroactively invalidate an already-issued offline token on a disconnected or modified client. Choose a short grace period if fast revocation is important, and validate protected server-side features on a trusted server.

See [the security audit](SECURITY-AUDIT.md) for rate limits, payment prerequisites, rollout instructions, and residual risks.
