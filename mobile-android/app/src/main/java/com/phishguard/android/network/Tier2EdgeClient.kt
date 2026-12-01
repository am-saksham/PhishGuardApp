package com.phishguard.android.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

/**
 * Provides runtime Play Integrity / Firebase App Check JWTs without embedding static API keys.
 */
fun interface AttestationTokenProvider {
    suspend fun getToken(): String?
}

data class PrefixLookupResult(
    val candidateFullHashesHex: List<String>,
    val cacheTtlSeconds: Long,
    val listVersion: Long,
    val fromLocalCache: Boolean,
)

data class DeltaFetchResult(
    val pgdlBytes: ByteArray,
    val listVersion: Long,
)

interface EdgeLookupApi {
    suspend fun lookupPrefixes(prefixesHex: List<String>): PrefixLookupResult

    suspend fun fetchDelta(sinceVersion: Long): DeltaFetchResult
}

/**
 * Tier 2 privacy-preserving edge client:
 * - Enforces a strict 300ms call timeout on critical-path lookups.
 * - Sends ONLY 4-byte SHA-256 hex prefixes (never cleartext URLs).
 * - Honors server Cache-TTL-Seconds for client-side k-anonymity caching.
 */
class Tier2EdgeClient(
    private val baseUrl: String,
    private val attestationProvider: AttestationTokenProvider = AttestationTokenProvider { null },
    socketFactory: SocketFactory? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    timeoutMs: Long = 300L,
    deltaTimeoutMs: Long = maxOf(timeoutMs, 5_000L),
) : EdgeLookupApi {
    private val client: OkHttpClient =
        OkHttpClient
            .Builder()
            .connectTimeout(minOf(200L, timeoutMs), TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .writeTimeout(minOf(200L, timeoutMs), TimeUnit.MILLISECONDS)
            .callTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .apply {
                if (socketFactory != null) {
                    socketFactory(socketFactory)
                }
            }.build()

    private val deltaClient: OkHttpClient =
        client
            .newBuilder()
            .connectTimeout(minOf(2_000L, deltaTimeoutMs), TimeUnit.MILLISECONDS)
            .readTimeout(deltaTimeoutMs, TimeUnit.MILLISECONDS)
            .writeTimeout(minOf(2_000L, deltaTimeoutMs), TimeUnit.MILLISECONDS)
            .callTimeout(deltaTimeoutMs, TimeUnit.MILLISECONDS)
            .build()

    private data class CachedEntry(
        val fullHashes: List<String>,
        val expiresAtMs: Long,
        val listVersion: Long,
    )

    private val prefixCache = ConcurrentHashMap<String, CachedEntry>()

    override suspend fun lookupPrefixes(prefixesHex: List<String>): PrefixLookupResult =
        withContext(Dispatchers.IO) {
            val cleanPrefixes = prefixesHex.map { it.lowercase() }.distinct()
            val now = clockMs()

            val cachedMatches = mutableListOf<String>()
            val uncached = mutableListOf<String>()
            var cachedVersion = 0L

            for (pfx in cleanPrefixes) {
                val entry = prefixCache[pfx]
                if (entry != null && entry.expiresAtMs > now) {
                    cachedMatches.addAll(entry.fullHashes)
                    cachedVersion = maxOf(cachedVersion, entry.listVersion)
                } else {
                    uncached.add(pfx)
                }
            }

            if (uncached.isEmpty()) {
                return@withContext PrefixLookupResult(
                    candidateFullHashesHex = cachedMatches.distinct(),
                    cacheTtlSeconds = 300L,
                    listVersion = cachedVersion,
                    fromLocalCache = true,
                )
            }

            val payload =
                JSONObject()
                    .put("prefixes", JSONArray(uncached))
                    .toString()
                    .toRequestBody(JSON_MEDIA_TYPE)

            val reqBuilder =
                Request
                    .Builder()
                    .url("${baseUrl.trimEnd('/')}/v1/hashes:lookup")
                    .post(payload)

            val token = attestationProvider.getToken()
            if (!token.isNullOrBlank()) {
                reqBuilder.header("X-PhishGuard-Attestation", token)
            }

            client.newCall(reqBuilder.build()).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw IOException("edge lookup failed with HTTP ${resp.code}")
                }
                val bodyText = resp.body?.string() ?: throw IOException("empty edge lookup body")
                val json = JSONObject(bodyText)

                val ttlHeader = resp.header("Cache-TTL-Seconds")?.toLongOrNull()
                val ttlSeconds = ttlHeader ?: json.optLong("cache_ttl_seconds", 300L)
                val listVersion = json.optLong("list_version", 0L)
                val expiresAt = clockMs() + ttlSeconds.coerceAtLeast(1L) * 1000L

                val matchesArr = json.optJSONArray("matches") ?: JSONArray()
                val returnedMap = HashMap<String, List<String>>()
                for (i in 0 until matchesArr.length()) {
                    val obj = matchesArr.getJSONObject(i)
                    val pfx = obj.getString("prefix").lowercase()
                    val fullArr = obj.optJSONArray("full_hashes") ?: JSONArray()
                    val fullList =
                        List(fullArr.length()) { idx ->
                            fullArr.getString(idx).lowercase()
                        }
                    returnedMap[pfx] = fullList
                }

                for (pfx in uncached) {
                    val hits = returnedMap[pfx].orEmpty()
                    prefixCache[pfx] = CachedEntry(hits, expiresAt, listVersion)
                    cachedMatches.addAll(hits)
                }

                PrefixLookupResult(
                    candidateFullHashesHex = cachedMatches.distinct(),
                    cacheTtlSeconds = ttlSeconds,
                    listVersion = listVersion,
                    fromLocalCache = false,
                )
            }
        }

    override suspend fun fetchDelta(sinceVersion: Long): DeltaFetchResult =
        withContext(Dispatchers.IO) {
            val reqBuilder =
                Request
                    .Builder()
                    .url("${baseUrl.trimEnd('/')}/v1/lists/diff?since_version=$sinceVersion")
                    .get()

            val token = attestationProvider.getToken()
            if (!token.isNullOrBlank()) {
                reqBuilder.header("X-PhishGuard-Attestation", token)
            }

            deltaClient.newCall(reqBuilder.build()).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw IOException("delta sync failed with HTTP ${resp.code}")
                }
                val bytes = resp.body?.bytes() ?: throw IOException("empty delta body")
                val ver = resp.header("X-List-Version")?.toLongOrNull() ?: sinceVersion
                DeltaFetchResult(pgdlBytes = bytes, listVersion = ver)
            }
        }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}
