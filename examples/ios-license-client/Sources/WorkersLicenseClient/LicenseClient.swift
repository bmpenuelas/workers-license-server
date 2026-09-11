import CryptoKit
import Foundation
import Security

public struct LicenseConfiguration: Sendable {
    public let serverURL: URL
    public let product: String
    public let issuer: String
    public let audience: String
    /// Base64 SPKI DER Ed25519 public key. It is public and is safe to bundle.
    public let publicKeySPKIBase64: String

    public init(serverURL: URL, product: String, issuer: String, audience: String, publicKeySPKIBase64: String) throws {
        guard serverURL.scheme?.lowercased() == "https" else { throw LicenseError.httpsRequired }
        self.serverURL = serverURL; self.product = product; self.issuer = issuer; self.audience = audience; self.publicKeySPKIBase64 = publicKeySPKIBase64
    }
}

public enum LicenseError: Error, Equatable {
    case httpsRequired, malformedToken, unsupportedToken, invalidSignature, invalidConfiguration, wrongInstallation, offlineValidityExpired, notActivated, network, server(String)
}

public struct LicenseClaims: Codable, Equatable, Sendable {
    public let version: Int; public let iss: String; public let aud: String
    public let licenseId: String; public let productId: String; public let planId: String; public let activationId: String; public let deviceId: String
    public let issuedAt: String; public let expiresAt: String?; public let offlineValidUntil: String; public let entitlements: [String]
}

public struct ActivationResult: Sendable { public let claims: LicenseClaims; public let revalidateAfterDays: Int? }

public protocol SecureLicenseStore {
    func get(_ key: String) throws -> String?
    func set(_ key: String, value: String) throws
    func remove(_ key: String) throws
}

/** Keychain storage with device-only accessibility. Do not use UserDefaults for tokens. */
public final class KeychainLicenseStore: SecureLicenseStore {
    private let service: String
    public init(service: String = Bundle.main.bundleIdentifier ?? "workers-license") { self.service = service }
    public func get(_ key: String) throws -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var output: CFTypeRef?; let result = SecItemCopyMatching(query as CFDictionary, &output)
        if result == errSecItemNotFound { return nil }; guard result == errSecSuccess, let data = output as? Data else { throw LicenseError.server("Keychain read failed: \(result)") }
        return String(data: data, encoding: .utf8)
    }
    public func set(_ key: String, value: String) throws {
        let data = Data(value.utf8); let lookup: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key]
        let update = SecItemUpdate(lookup as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw LicenseError.server("Keychain update failed: \(update)") }
        var item = lookup; item[kSecValueData as String] = data; item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let add = SecItemAdd(item as CFDictionary, nil); guard add == errSecSuccess else { throw LicenseError.server("Keychain write failed: \(add)") }
    }
    public func remove(_ key: String) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: key]
        let result = SecItemDelete(query as CFDictionary); guard result == errSecSuccess || result == errSecItemNotFound else { throw LicenseError.server("Keychain delete failed: \(result)") }
    }
}

public protocol LicenseHTTPTransport { func post(url: URL, body: Data) async throws -> Data }
public struct URLSessionLicenseTransport: LicenseHTTPTransport {
    public init() {}
    public func post(url: URL, body: Data) async throws -> Data {
        var request = URLRequest(url: url); request.httpMethod = "POST"; request.timeoutInterval = 15; request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.httpBody = body
        do { let (data, response) = try await URLSession.shared.data(for: request); guard let http = response as? HTTPURLResponse else { throw LicenseError.network }; guard (200...299).contains(http.statusCode) else { throw LicenseError.server(String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)") }; return data } catch let error as LicenseError { throw error } catch { throw LicenseError.network }
    }
}

public final class LicenseClient {
    private let config: LicenseConfiguration; private let store: SecureLicenseStore; private let transport: LicenseHTTPTransport
    private static let deviceIDKey = "workers-license.device-id", tokenKey = "workers-license.activation-token"
    public init(configuration: LicenseConfiguration, store: SecureLicenseStore = KeychainLicenseStore(), transport: LicenseHTTPTransport = URLSessionLicenseTransport()) { config = configuration; self.store = store; self.transport = transport }

    public func activate(licenseKey: String, deviceName: String? = nil, appVersion: String? = nil) async throws -> ActivationResult {
        let deviceID = try deviceId(); let request = ActivateRequest(licenseKey: licenseKey, product: config.product, deviceId: deviceID, deviceName: deviceName, platform: "ios", appVersion: appVersion)
        let response: TokenResponse = try await post("/api/v1/licenses/activate", request)
        let claims = try verify(token: response.token, expectedDeviceId: deviceID)
        try store.set(Self.tokenKey, value: response.token) // The license key is never stored.
        return ActivationResult(claims: claims, revalidateAfterDays: response.revalidateAfterDays)
    }
    public func currentClaims(now: Date = Date()) throws -> LicenseClaims? { guard let token = try store.get(Self.tokenKey) else { return nil }; return try verify(token: token, expectedDeviceId: deviceId(), now: now) }
    public func revalidate() async throws -> ActivationResult {
        let deviceID = try deviceId(); let response: TokenResponse = try await post("/api/v1/licenses/validate", TokenRequest(activationToken: try token(), deviceId: deviceID)); let claims = try verify(token: response.token, expectedDeviceId: deviceID); try store.set(Self.tokenKey, value: response.token); return ActivationResult(claims: claims, revalidateAfterDays: response.revalidateAfterDays)
    }
    public func deactivate() async throws { let deviceID = try deviceId(); _: EmptyResponse = try await post("/api/v1/licenses/deactivate", TokenRequest(activationToken: try token(), deviceId: deviceID)); try store.remove(Self.tokenKey) }

    /** Checks exact `header.payload` bytes with CryptoKit before decoding claims. */
    public func verify(token: String, expectedDeviceId: String, now: Date = Date()) throws -> LicenseClaims {
        let segments = token.split(separator: ".", omittingEmptySubsequences: false); guard segments.count == 3, let headerData = base64URLData(String(segments[0])), let signature = base64URLData(String(segments[2])) else { throw LicenseError.malformedToken }
        let header = try JSONDecoder().decode(TokenHeader.self, from: headerData); guard header.alg == "EdDSA", header.typ == "JWT", header.kid == "default" else { throw LicenseError.unsupportedToken }
        guard let spki = Data(base64Encoded: config.publicKeySPKIBase64), let rawKey = rawEd25519Key(from: spki) else { throw LicenseError.invalidConfiguration }
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: rawKey); guard key.isValidSignature(signature, for: Data("\(segments[0]).\(segments[1])".utf8)) else { throw LicenseError.invalidSignature }
        guard let claimData = base64URLData(String(segments[1])) else { throw LicenseError.malformedToken }; let claims = try JSONDecoder().decode(LicenseClaims.self, from: claimData)
        guard claims.version == 1, claims.iss == config.issuer, claims.aud == config.audience, claims.productId == config.product, claims.deviceId == expectedDeviceId else { throw LicenseError.wrongInstallation }
        let formatter = ISO8601DateFormatter(); guard let offline = formatter.date(from: claims.offlineValidUntil), now < offline else { throw LicenseError.offlineValidityExpired }
        if let expiresAt = claims.expiresAt, let expiry = formatter.date(from: expiresAt), now >= expiry { throw LicenseError.offlineValidityExpired }
        return claims
    }

    private func deviceId() throws -> String { if let existing = try store.get(Self.deviceIDKey) { return existing }; let created = UUID().uuidString; try store.set(Self.deviceIDKey, value: created); return created }
    private func token() throws -> String { guard let value = try store.get(Self.tokenKey) else { throw LicenseError.notActivated }; return value }
    private func post<Request: Encodable, Response: Decodable>(_ path: String, _ request: Request) async throws -> Response { let data = try JSONEncoder().encode(request); let response = try await transport.post(url: URL(string: path, relativeTo: config.serverURL)!, body: data); return try JSONDecoder().decode(Response.self, from: response) }
}

private func base64URLData(_ value: String) -> Data? { guard value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else { return nil }; return Data(base64Encoded: value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/").padding(toLength: ((value.count + 3) / 4) * 4, withPad: "=", startingAt: 0)) }
private func rawEd25519Key(from spki: Data) -> Data? { let prefix = Data([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]); guard spki.count == 44, spki.starts(with: prefix) else { return nil }; return spki.suffix(32) }
private struct TokenHeader: Decodable { let alg: String; let typ: String; let kid: String }
private struct ActivateRequest: Encodable { let licenseKey: String; let product: String; let deviceId: String; let deviceName: String?; let platform: String; let appVersion: String? }
private struct TokenRequest: Encodable { let activationToken: String; let deviceId: String }
private struct TokenResponse: Decodable { let token: String; let revalidateAfterDays: Int? }
private struct EmptyResponse: Decodable {}
