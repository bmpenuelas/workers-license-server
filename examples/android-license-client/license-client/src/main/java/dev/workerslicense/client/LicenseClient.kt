package dev.workerslicense.client

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.UUID

/** Only the public signing key belongs in an app binary. */
data class LicenseConfiguration(
    val serverUrl: String,
    val product: String,
    val productId: String,
    val issuer: String,
    val audience: String,
    val publicKeySpkiBase64: String,
) {
    init { require(URI(serverUrl).scheme == "https" && URI(serverUrl).host != null && URI(serverUrl).userInfo == null) { "License server URL must use HTTPS" } }
}

data class LicenseClaims(
    val entitlements: Set<String>, val expiresAt: Instant?, val offlineValidUntil: Instant,
    val licenseId: String, val activationId: String, val deviceId: String,
)
data class ActivationResult(val claims: LicenseClaims, val revalidateAfterDays: Int?)
class LicenseException(message: String, val code: String? = null) : Exception(message)

interface SecureLicenseStore {
    suspend fun get(key: String): String?
    suspend fun set(key: String, value: String)
    suspend fun remove(key: String)
}

/** A Keystore-encrypted store. Do not replace this with ordinary SharedPreferences. */
class AndroidKeystoreLicenseStore(context: Context) : SecureLicenseStore {
    private val preferences = EncryptedSharedPreferences.create(
        context, "workers-license", MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )
    override suspend fun get(key: String) = preferences.getString(key, null)
    override suspend fun set(key: String, value: String) { check(preferences.edit().putString(key, value).commit()) { "Secure storage write failed" } }
    override suspend fun remove(key: String) { check(preferences.edit().remove(key).commit()) { "Secure storage removal failed" } }
}

/** The transport can be replaced with an app's approved HTTP stack. */
interface LicenseHttpTransport { suspend fun post(url: String, body: JSONObject): JSONObject }

/** Dependency-free HTTPS transport with fixed timeouts and main-thread-safe I/O. */
class HttpUrlConnectionLicenseTransport : LicenseHttpTransport {
    override suspend fun post(url: String, body: JSONObject): JSONObject = withContext(Dispatchers.IO) {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            instanceFollowRedirects = false; useCaches = false; requestMethod = "POST"; connectTimeout = 15_000; readTimeout = 15_000; doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        try {
            connection.outputStream.bufferedWriter().use { it.write(body.toString()) }
            val response = (if (connection.responseCode in 200..299) connection.inputStream else connection.errorStream)
                ?.use { stream -> val output = ByteArrayOutputStream(); val buffer = ByteArray(4096); while (true) { val count = stream.read(buffer); if (count < 0) break; if (output.size() + count > 65_536) throw LicenseException("Server response is too large"); output.write(buffer, 0, count) }; String(output.toByteArray(), StandardCharsets.UTF_8) } ?: "{}"
            if (connection.responseCode !in 200..299) {
                val code = runCatching { JSONObject(response).optJSONObject("error")?.optString("code") }.getOrNull()
                throw LicenseException("License server rejected the request", code)
            }
            JSONObject(response)
        } finally { connection.disconnect() }
    }
}

class LicenseClient(
    private val config: LicenseConfiguration,
    private val store: SecureLicenseStore,
    private val http: LicenseHttpTransport,
) {
    private val deviceMutex = Mutex()
    suspend fun activate(licenseKey: String, deviceName: String? = null, appVersion: String? = null): ActivationResult {
        val deviceId = deviceId()
        val body = JSONObject().put("licenseKey", licenseKey).put("product", config.product).put("deviceId", deviceId)
            .put("platform", "android").also { if (deviceName != null) it.put("deviceName", deviceName); if (appVersion != null) it.put("appVersion", appVersion) }
        val response = post(endpoint("/api/v1/licenses/activate"), body)
        val token = response.requiredToken()
        val claims = verify(token, deviceId)
        store.set(TOKEN, token) // The entered key is intentionally never persisted.
        return ActivationResult(claims, response.optIntOrNull("revalidateAfterDays"))
    }

    suspend fun currentClaims(now: Instant = Instant.now()): LicenseClaims? {
        val token = store.get(TOKEN) ?: return null
        return verify(token, deviceId(), now)
    }

    suspend fun revalidate(): ActivationResult {
        val deviceId = deviceId(); val response = post(endpoint("/api/v1/licenses/validate"), JSONObject().put("activationToken", token()).put("deviceId", deviceId))
        val nextToken = response.requiredToken(); val claims = verify(nextToken, deviceId)
        store.set(TOKEN, nextToken)
        return ActivationResult(claims, response.optIntOrNull("revalidateAfterDays"))
    }

    suspend fun deactivate() {
        val deviceId = deviceId(); post(endpoint("/api/v1/licenses/deactivate"), JSONObject().put("activationToken", token()).put("deviceId", deviceId))
        store.remove(TOKEN)
    }

    private suspend fun deviceId(): String = deviceMutex.withLock { store.get(DEVICE_ID) ?: UUID.randomUUID().toString().also { store.set(DEVICE_ID, it) } }
    private suspend fun post(url: String, body: JSONObject): JSONObject = try { http.post(url, body) } catch (error: LicenseException) {
        if (error.code in setOf("LICENSE_REVOKED", "LICENSE_SUSPENDED", "LICENSE_EXPIRED", "DEVICE_NOT_ACTIVATED", "INVALID_ACTIVATION_TOKEN")) store.remove(TOKEN)
        throw error
    }
    private suspend fun token(): String = store.get(TOKEN) ?: throw LicenseException("This installation has not been activated.")
    private fun endpoint(path: String) = URI(config.serverUrl).resolve(path).toString()

    /** Verifies literal header.payload bytes before reading claims. Requires Android API 33+. */
    fun verify(token: String, expectedDeviceId: String, now: Instant = Instant.now()): LicenseClaims {
        if (token.length > 10_000) throw LicenseException("Malformed activation token.")
        val parts = token.split("."); if (parts.size != 3) throw LicenseException("Malformed activation token.")
        val decoder = Base64.getUrlDecoder()
        val header = JSONObject(String(decoder.decode(parts[0]), StandardCharsets.UTF_8))
        if (header.optString("alg") != "EdDSA" || header.optString("typ") != "JWT" || header.optString("kid") != "default") throw LicenseException("Unsupported activation token.")
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(config.publicKeySpkiBase64))))
        verifier.update("${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.UTF_8))
        if (!verifier.verify(decoder.decode(parts[2]))) throw LicenseException("Invalid activation token signature.")
        val payload = JSONObject(String(decoder.decode(parts[1]), StandardCharsets.UTF_8))
        if (!payload.has("expiresAt")) throw LicenseException("Missing expiry claim")
        val expires = if (payload.isNull("expiresAt")) null else Instant.parse(payload.getString("expiresAt"))
        val issued = Instant.parse(payload.getString("issuedAt"))
        if (issued.isAfter(now.plusSeconds(300))) throw LicenseException("Token issued in the future")
        val offline = Instant.parse(payload.getString("offlineValidUntil"))
        if (payload.optInt("version") != 1 || payload.optString("iss") != config.issuer || payload.optString("aud") != config.audience || payload.optString("productId") != config.productId || payload.optString("deviceId") != expectedDeviceId) throw LicenseException("Token belongs to another app or installation.")
        if ((expires != null && !now.isBefore(expires)) || !now.isBefore(offline)) throw LicenseException("Token is no longer usable offline.")
        val entitlements = payload.getJSONArray("entitlements").strings().toSet()
        return LicenseClaims(entitlements, expires, offline, payload.getString("licenseId"), payload.getString("activationId"), expectedDeviceId)
    }

    private fun JSONObject.requiredToken(): String = optString("token").takeIf { it.isNotBlank() } ?: throw LicenseException("License server did not return a token.")
    private fun JSONObject.optIntOrNull(key: String): Int? = if (has(key) && !isNull(key)) getInt(key) else null
    private fun JSONArray.strings(): List<String> = List(length()) { getString(it) }
    private companion object { const val DEVICE_ID = "device-id"; const val TOKEN = "activation-token" }
}
