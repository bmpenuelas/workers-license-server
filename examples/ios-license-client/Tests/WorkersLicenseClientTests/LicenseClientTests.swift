import CryptoKit
import Foundation
import XCTest
@testable import WorkersLicenseClient

final class LicenseClientTests: XCTestCase {
    func testActivationVerifiesTokenAndNeverStoresLicenseKey() async throws {
        let privateKey = Curve25519.Signing.PrivateKey(); let store = MemoryStore(); try store.set("workers-license.device-id", value: "device-under-test")
        let configuration = try config(privateKey); let token = try signedToken(privateKey, deviceId: "device-under-test")
        let client = LicenseClient(configuration: configuration, store: store, transport: StubTransport(data: try JSONEncoder().encode(TokenPayload(token: token, revalidateAfterDays: 7))))
        let result = try await client.activate(licenseKey: "ABCD-EFGH-JKLM-NPQR")
        XCTAssertEqual(result.claims.entitlements, ["pro"]); XCTAssertFalse(store.values.values.contains("ABCD-EFGH-JKLM-NPQR"))
    }
    func testRejectsSignedTokenForAnotherDevice() throws {
        let key = Curve25519.Signing.PrivateKey(); let client = LicenseClient(configuration: try config(key), store: MemoryStore(), transport: StubTransport(data: Data()))
        XCTAssertThrowsError(try client.verify(token: signedToken(key, deviceId: "other-device"), expectedDeviceId: "this-device"))
    }
    private func config(_ key: Curve25519.Signing.PrivateKey) throws -> LicenseConfiguration { try LicenseConfiguration(serverURL: URL(string: "https://licenses.example.test")!, product: "example", productId: "product-uuid", issuer: "https://licenses.example.test", audience: "example-clients", publicKeySPKIBase64: spki(for: key.publicKey).base64EncodedString()) }
    private func spki(for key: Curve25519.Signing.PublicKey) -> Data { Data([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]) + key.rawRepresentation }
    private func signedToken(_ key: Curve25519.Signing.PrivateKey, deviceId: String) throws -> String {
        func part(_ value: String) -> String { Data(value.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
        let header = part("{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"default\"}"); let payload = part("{\"version\":1,\"iss\":\"https://licenses.example.test\",\"aud\":\"example-clients\",\"licenseId\":\"license\",\"productId\":\"product-uuid\",\"planId\":\"pro\",\"activationId\":\"activation\",\"deviceId\":\"\(deviceId)\",\"issuedAt\":\"2026-01-01T00:00:00.123Z\",\"expiresAt\":null,\"offlineValidUntil\":\"2030-01-01T00:00:00Z\",\"entitlements\":[\"pro\"]}")
        let input = "\(header).\(payload)"; return "\(input).\(try key.signature(for: Data(input.utf8)).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""))"
    }
}
private final class MemoryStore: SecureLicenseStore { var values = [String: String](); func get(_ key: String) throws -> String? { values[key] }; func set(_ key: String, value: String) throws { values[key] = value }; func remove(_ key: String) throws { values[key] = nil } }
private struct StubTransport: LicenseHTTPTransport { let data: Data; func post(url: URL, body: Data) async throws -> Data { data } }
private struct TokenPayload: Encodable { let token: String; let revalidateAfterDays: Int }
