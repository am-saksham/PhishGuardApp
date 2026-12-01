package com.phishguard.android.network

import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.TimeUnit

class Tier2EdgeClientTest {
    private lateinit var server: MockWebServer

    @Before
    fun setup() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun teardown() {
        server.shutdown()
    }

    @Test
    fun honorsCacheTtlHeaderAndAttachesAttestationToken() =
        runTest {
            val hashHex = "a1b2c3d4" + "0".repeat(56)
            server.enqueue(
                MockResponse()
                    .setHeader("Cache-TTL-Seconds", "120")
                    .setBody(
                        """{"matches":[{"prefix":"a1b2c3d4","full_hashes":["$hashHex"]}],"cache_ttl_seconds":120,"list_version":7}""",
                    ),
            )

            var fakeNow = 1_000_000L
            val client =
                Tier2EdgeClient(
                    baseUrl = server.url("/").toString(),
                    attestationProvider = AttestationTokenProvider { "signed-integrity-jwt" },
                    clockMs = { fakeNow },
                    timeoutMs = 300L,
                )

            val first = client.lookupPrefixes(listOf("A1B2C3D4"))
            assertFalse(first.fromLocalCache)
            assertEquals(listOf(hashHex), first.candidateFullHashesHex)
            assertEquals(120L, first.cacheTtlSeconds)

            val req = server.takeRequest()
            assertEquals("signed-integrity-jwt", req.getHeader("X-PhishGuard-Attestation"))

            // Second lookup within 120s TTL must hit local cache with zero network requests
            fakeNow += 30_000L
            val second = client.lookupPrefixes(listOf("a1b2c3d4"))
            assertTrue(second.fromLocalCache)
            assertEquals(1, server.requestCount)
        }

    @Test
    fun fetchesBinaryPgdlDeltaAndListVersionHeader() =
        runTest {
            val pgdlPayload = "PGDL".toByteArray() + byteArrayOf(1, 0, 0, 0)
            server.enqueue(
                MockResponse()
                    .setHeader("X-List-Version", "19")
                    .setBody(okio.Buffer().write(pgdlPayload)),
            )

            val client = Tier2EdgeClient(baseUrl = server.url("/").toString(), timeoutMs = 300L)
            val delta = client.fetchDelta(sinceVersion = 15L)
            assertEquals(19L, delta.listVersion)
            assertArrayEquals(pgdlPayload, delta.pgdlBytes)
        }

    @Test
    fun deltaSyncAllowsLongerDownloadThan300msLookupBudget() =
        runTest {
            val pgdlPayload = "PGDL".toByteArray() + byteArrayOf(1, 0, 0, 0)
            server.enqueue(
                MockResponse()
                    .setHeadersDelay(350, TimeUnit.MILLISECONDS)
                    .setHeader("X-List-Version", "20")
                    .setBody(okio.Buffer().write(pgdlPayload)),
            )

            val client =
                Tier2EdgeClient(
                    baseUrl = server.url("/").toString(),
                    timeoutMs = 200L,
                    deltaTimeoutMs = 2_000L,
                )
            val delta = client.fetchDelta(sinceVersion = 19L)
            assertEquals(20L, delta.listVersion)
            assertArrayEquals(pgdlPayload, delta.pgdlBytes)
        }
}
