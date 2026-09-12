package dev.workerslicense.client

import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class LicenseClientTest {
    @Test fun `activation verifies token and does not retain the entered key`() = runTest {
        val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); val memory = MemoryStore().apply { values["device-id"] = "device-under-test" }
        val config = LicenseConfiguration("https://licenses.example.test", "example", "product-uuid", "https://licenses.example.test", "example-clients", Base64.getEncoder().encodeToString(keys.public.encoded))
        val token = signedToken(keys, "device-under-test")
        val client = LicenseClient(config, memory, object : LicenseHttpTransport { override suspend fun post(url: String, body: JSONObject) = JSONObject().put("token", token).put("revalidateAfterDays", 7) })
        val result = client.activate("ABCD-EFGH-JKLM-NPQR")
        assertEquals(setOf("pro"), result.claims.entitlements); assertFalse(memory.values.values.contains("ABCD-EFGH-JKLM-NPQR"))
    }

    @Test fun `rejects token for another device even when signed`() = runTest {
        val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); val config = LicenseConfiguration("https://licenses.example.test", "example", "product-uuid", "https://licenses.example.test", "example-clients", Base64.getEncoder().encodeToString(keys.public.encoded))
        val client = LicenseClient(config, MemoryStore(), object : LicenseHttpTransport { override suspend fun post(url: String, body: JSONObject) = JSONObject() })
        kotlin.test.assertFailsWith<LicenseException> { client.verify(signedToken(keys, "other-device"), "this-device") }
    }

    private fun signedToken(keys: java.security.KeyPair, deviceId: String): String {
        fun part(value: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(value.toByteArray())
        val header = part("{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"default\"}")
        val payload = part("{\"version\":1,\"iss\":\"https://licenses.example.test\",\"aud\":\"example-clients\",\"licenseId\":\"license\",\"productId\":\"product-uuid\",\"planId\":\"pro\",\"activationId\":\"activation\",\"deviceId\":\"$deviceId\",\"issuedAt\":\"2026-01-01T00:00:00.123Z\",\"expiresAt\":null,\"offlineValidUntil\":\"2030-01-01T00:00:00Z\",\"entitlements\":[\"pro\"]}")
        val signature = Signature.getInstance("Ed25519").apply { initSign(keys.private); update("$header.$payload".toByteArray()) }.sign()
        return "$header.$payload.${Base64.getUrlEncoder().withoutPadding().encodeToString(signature)}"
    }
    private class MemoryStore : SecureLicenseStore { val values = mutableMapOf<String, String>(); override suspend fun get(key: String) = values[key]; override suspend fun set(key: String, value: String) { values[key] = value }; override suspend fun remove(key: String) { values.remove(key) } }
}
