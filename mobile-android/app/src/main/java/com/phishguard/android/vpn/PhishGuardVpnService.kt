package com.phishguard.android.vpn

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import com.phishguard.android.BuildConfig
import com.phishguard.android.engine.Tier1Evaluator
import com.phishguard.android.engine.UniFfiTier1Evaluator
import com.phishguard.android.network.EdgeLookupApi
import com.phishguard.android.network.Tier2EdgeClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket
import javax.net.SocketFactory

/**
 * Interception Path A:
 * Opens a local TUN interface routing DNS queries (10.0.0.1/32), parses UDP/53 packets in Rust,
 * calls VpnService.protect() on every upstream socket to prevent routing loops, returns NXDOMAIN
 * for confirmed malicious domains, and raises a local threat notification.
 */
class PhishGuardVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var readerJob: Job? = null

    private val tier1: Tier1Evaluator by lazy { UniFfiTier1Evaluator() }

    @Volatile
    private var cachedUpstreams: List<InetAddress> = emptyList()

    @Volatile
    private var preferredUpstream: InetAddress? = null
    private val edgeClient: EdgeLookupApi by lazy {
        Tier2EdgeClient(
            baseUrl = BuildConfig.EDGE_API_BASE_URL,
            socketFactory = ProtectedSocketFactory(),
            timeoutMs = 300L,
        )
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpnSession()
            return START_NOT_STICKY
        }
        startForeground(
            ThreatNotifier.VPN_NOTIFICATION_ID,
            ThreatNotifier.buildVpnForegroundNotification(this),
        )
        startVpnSession()
        return START_STICKY
    }

    private fun startVpnSession() {
        if (readerJob?.isActive == true) {
            return
        }
        cachedUpstreams = discoverUpstreamAddresses()
        preferredUpstream = cachedUpstreams.firstOrNull()
        val builder =
            Builder()
                .setSession("PhishGuard DNS Shield")
                .addAddress(TUN_CLIENT_IP, 32)
                .addDnsServer(TUN_DNS_IP)
                .addRoute(TUN_DNS_IP, 32)
                .setMtu(1500)

        val pfd = builder.establish()
        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null; permission missing?")
            VpnStateStore.setVpnActive(false, "VPN permission missing")
            stopSelf()
            return
        }
        tunInterface = pfd
        VpnStateStore.setVpnActive(true, "DNS TUN active (10.0.0.1)")

        readerJob =
            serviceScope.launch {
                runTunLoop(pfd)
            }
    }

    private fun runTunLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(2048)

        val processor =
            DnsTunProcessor(
                tier1 = tier1,
                edgeClient = edgeClient,
                scope = serviceScope,
                forwardDnsPayload = { query -> forwardDnsQuery(query) },
                writeTunPacket = { reply ->
                    synchronized(output) {
                        output.write(reply)
                    }
                },
                onBlockedDomain = { domain, reason ->
                    ThreatNotifier.notifyBlockedDomain(
                        context = this,
                        domain = domain,
                        reason = reason,
                    )
                },
            )

        while (serviceScope.isActive) {
            val readLen =
                try {
                    input.read(buffer)
                } catch (_: Exception) {
                    break
                }
            if (readLen <= 0) {
                continue
            }
            processor.processPacket(buffer.copyOf(readLen))
        }
    }

    private fun forwardDnsQuery(dnsPayload: ByteArray): ByteArray? {
        val initialList = orderedUpstreamCandidates()
        queryUpstreams(dnsPayload, initialList)?.let { return it }

        val refreshed = discoverUpstreamAddresses()
        cachedUpstreams = refreshed
        return queryUpstreams(dnsPayload, refreshed)
    }

    private fun orderedUpstreamCandidates(): List<InetAddress> {
        val base = cachedUpstreams.ifEmpty { discoverUpstreamAddresses().also { cachedUpstreams = it } }
        val preferred = preferredUpstream ?: return base
        return buildList {
            add(preferred)
            for (addr in base) {
                if (addr != preferred) {
                    add(addr)
                }
            }
        }
    }

    private fun queryUpstreams(
        dnsPayload: ByteArray,
        upstreams: List<InetAddress>,
    ): ByteArray? {
        for (upstreamAddr in upstreams) {
            try {
                DatagramSocket().use { sock ->
                    // Critical loop prevention: mark upstream socket exempt from VPN routing.
                    if (!protect(sock)) {
                        Log.w(TAG, "VpnService.protect() returned false for upstream DNS socket")
                    }
                    sock.soTimeout = UPSTREAM_DNS_TIMEOUT_MS
                    val outPacket = DatagramPacket(dnsPayload, dnsPayload.size, upstreamAddr, 53)
                    sock.send(outPacket)

                    val respBuf = ByteArray(1500)
                    val respPacket = DatagramPacket(respBuf, respBuf.size)
                    sock.receive(respPacket)
                    preferredUpstream = upstreamAddr
                    return respBuf.copyOf(respPacket.length)
                }
            } catch (ex: Exception) {
                Log.d(TAG, "Upstream DNS forward to ${upstreamAddr.hostAddress} failed: ${ex.message}")
            }
        }
        return null
    }

    @Suppress("DEPRECATION")
    private fun discoverUpstreamAddresses(): List<InetAddress> {
        val cm = getSystemService(ConnectivityManager::class.java)
        val discovered = mutableListOf<String>()
        if (cm != null) {
            val networks =
                cm.allNetworks.sortedByDescending { net ->
                    val caps = cm.getNetworkCapabilities(net)
                    val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
                    val isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                    (if (isValidated) 2 else 0) + (if (isWifi) 1 else 0)
                }
            for (network in networks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue
                }
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue
                }
                val lp = cm.getLinkProperties(network) ?: continue
                for (dns in lp.dnsServers) {
                    if (dns is Inet4Address) {
                        dns.hostAddress?.let { discovered.add(it) }
                    }
                }
            }
        }
        return mergeUpstreamDnsCandidates(discovered).map { InetAddress.getByName(it) }
    }

    private fun stopVpnSession() {
        readerJob?.cancel()
        readerJob = null
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        VpnStateStore.setVpnActive(false, "Stopped")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpnSession()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnSession()
        serviceScope.cancel()
        super.onDestroy()
    }

    private inner class ProtectedSocketFactory : SocketFactory() {
        private val delegate = getDefault()

        override fun createSocket(): Socket = delegate.createSocket().also { protect(it) }

        override fun createSocket(
            host: String?,
            port: Int,
        ): Socket = delegate.createSocket(host, port).also { protect(it) }

        override fun createSocket(
            host: String?,
            port: Int,
            localHost: InetAddress?,
            localPort: Int,
        ): Socket = delegate.createSocket(host, port, localHost, localPort).also { protect(it) }

        override fun createSocket(
            host: InetAddress?,
            port: Int,
        ): Socket = delegate.createSocket(host, port).also { protect(it) }

        override fun createSocket(
            address: InetAddress?,
            port: Int,
            localAddress: InetAddress?,
            localPort: Int,
        ): Socket = delegate.createSocket(address, port, localAddress, localPort).also { protect(it) }
    }

    companion object {
        const val ACTION_START = "com.phishguard.android.vpn.START"
        const val ACTION_STOP = "com.phishguard.android.vpn.STOP"
        private const val TAG = "PhishGuardVpnService"
        private const val TUN_CLIENT_IP = "10.0.0.2"
        private const val TUN_DNS_IP = "10.0.0.1"
        private const val UPSTREAM_DNS_TIMEOUT_MS = 600
        private val DEFAULT_FALLBACK_DNS_IPS = listOf("8.8.8.8", "4.2.2.2", "1.1.1.1")

        internal fun mergeUpstreamDnsCandidates(
            discoveredIps: List<String>,
            fallbackIps: List<String> = DEFAULT_FALLBACK_DNS_IPS,
        ): List<String> {
            val excluded = setOf(TUN_DNS_IP, TUN_CLIENT_IP, "127.0.0.1", "0.0.0.0", "::1")
            return (discoveredIps + fallbackIps)
                .map { it.trim() }
                .filter { it.isNotEmpty() && it !in excluded }
                .distinct()
        }
    }
}
