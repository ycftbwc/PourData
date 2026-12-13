package com.pourdata.app.vpn

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.pourdata.app.PourDataApplication
import com.pourdata.app.data.AppRuleEntity
import com.pourdata.app.data.AppSettings
import com.pourdata.app.dns.DnsPacket
import com.pourdata.app.dns.DnsUpstreamForwarder
import com.pourdata.app.proxy.LocalTlsProxyServer
import com.pourdata.app.proxy.RootCaInstaller
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class PourDataVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var notificationManager: VpnNotificationManager
    private lateinit var appUidResolver: AppUidResolver

    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var notificationJob: Job? = null
    private var rulesObserverJob: Job? = null
    private var localProxyServer: LocalTlsProxyServer? = null
    private var tcpRelayManager: TcpRelayManager? = null
    private var udpRelayManager: UdpRelayManager? = null

    private data class UdpFlowKey(
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private data class UdpFlowDecision(
        val appPackage: String,
        val isMitmBypass: Boolean,
        @Volatile var lastSeenMs: Long
    )

    private val appRulesCache = ConcurrentHashMap<String, AppRuleEntity>()
    private val udpFlowCache = ConcurrentHashMap<UdpFlowKey, UdpFlowDecision>()
    private val resolvedHostIps = ConcurrentHashMap<String, List<InetAddress>>()
    private val writeLock = Any()

    private var vpnIoDispatcher: ExecutorCoroutineDispatcher? = null

    @Volatile
    private var systemDnsServers: List<String> = emptyList()

    @Volatile
    private var ipv6Enabled: Boolean = false

    @Volatile
    private var isPaused: Boolean = false

    @Volatile
    private var isSystemCaVerified: Boolean = false

    override fun onCreate() {
        super.onCreate()
        notificationManager = VpnNotificationManager(this)
        appUidResolver = AppUidResolver(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            VpnNotificationManager.ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return Service.START_NOT_STICKY
            }
            VpnNotificationManager.ACTION_PAUSE -> {
                isPaused = true
                VpnStateHolder.update { it.copy(isPaused = true) }
                refreshNotification()
                return Service.START_STICKY
            }
            VpnNotificationManager.ACTION_RESUME -> {
                isPaused = false
                VpnStateHolder.update { it.copy(isPaused = false) }
                refreshNotification()
                return Service.START_STICKY
            }
            VpnNotificationManager.ACTION_START, null -> {
                startVpn()
                return Service.START_STICKY
            }
            else -> return Service.START_STICKY
        }
    }

    private fun startVpn() {
        if (vpnInterface != null) return

        val container = PourDataApplication.container
        val settings = container.settingsRepository.settings.value
        val mode = if (settings.deepOptimizationEnabled) {
            VpnMode.DEEP_OPTIMIZATION
        } else {
            VpnMode.DNS_ONLY
        }

        val initialStatus = VpnStatus(
            isRunning = true,
            isPaused = isPaused,
            mode = mode,
            activeSessions = 0,
            proxyPort = 0
        )

        val notification = notificationManager.buildNotification(initialStatus)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                VpnNotificationManager.NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(VpnNotificationManager.NOTIFICATION_ID, notification)
        }

        // Load initial app rules synchronously before building tun0
        val initialRules = runBlocking {
            try {
                container.database.appRuleDao().observeAll().first()
            } catch (_: Exception) {
                emptyList()
            }
        }
        appRulesCache.clear()
        for (rule in initialRules) {
            appRulesCache[rule.packageName] = rule
        }

        rulesObserverJob?.cancel()
        rulesObserverJob = serviceScope.launch {
            container.database.appRuleDao().observeAll().collect { rules ->
                appRulesCache.clear()
                for (rule in rules) {
                    appRulesCache[rule.packageName] = rule
                }
            }
        }

        systemDnsServers = captureSystemDnsServers()
        val hasIpv6 = hasActiveIpv6Connectivity()
        ipv6Enabled = hasIpv6
        val builder = Builder()
            .setSession("PourData")
            .setMtu(VPN_MTU)
            .addAddress(VIRTUAL_IPV4_ADDR, 32)
            .addRoute("0.0.0.0", 1)
            .addRoute("128.0.0.0", 1)
            .addDnsServer(VIRTUAL_DNS_IPV4)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        if (hasIpv6) {
            builder
                .addAddress(VIRTUAL_IPV6_ADDR, 128)
                .addRoute("2000::", 3)
                .addRoute("fc00::", 7)
                .addDnsServer(VIRTUAL_DNS_IPV6)
        }

        // Prevent routing loops by excluding PourData itself
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
        }

        // Exclude user-configured VPN bypass apps
        for (rule in initialRules) {
            if (rule.vpnBypass) {
                try {
                    builder.addDisallowedApplication(rule.packageName)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
        }

        vpnInterface = builder.establish()
        if (vpnInterface == null) {
            stopVpn()
            stopSelf()
            return
        }

        vpnIoDispatcher?.close()
        val ioDispatcher = Executors.newCachedThreadPool().asCoroutineDispatcher()
        vpnIoDispatcher = ioDispatcher

        val proxy = LocalTlsProxyServer(
            settingsRepository = container.settingsRepository,
            statsRepository = container.statsRepository,
            caCertificateManager = container.caCertificateManager,
            cloudflareBypassDetector = container.cloudflareBypassDetector,
            certPinningBypassManager = container.certPinningBypassManager,
            httpTrafficOptimizer = container.createHttpTrafficOptimizer(
                protectSocket = { socket -> protect(socket) },
                resolveAlternateIps = { host -> resolveHostCandidates(host) }
            ),
            protectSocket = { socket -> protect(socket) },
            isSystemCaVerified = { isSystemCaVerified },
            ioDispatcher = ioDispatcher,
            resolveAlternateIps = { host -> resolveHostCandidates(host) }
        )
        proxy.start()
        localProxyServer = proxy
        val proxyPort = proxy.localPort

        VpnStateHolder.update {
            it.copy(
                isRunning = true,
                isPaused = isPaused,
                mode = mode,
                proxyPort = proxyPort,
                privateDnsStatus = PrivateDnsDetector.detect(this)
            )
        }

        startPacketLoop()
        startNotificationUpdater()

        if (settings.deepOptimizationEnabled) {
            serviceScope.launch(Dispatchers.IO) {
                try {
                    val cert = container.caCertificateManager.getRootCaCertificate()
                    val alreadyInZygote = RootCaInstaller.isInstalledInZygote(cert)
                    isSystemCaVerified = alreadyInZygote
                    if (!alreadyInZygote && settings.rootCaAutoInstallEnabled) {
                        val pem = container.caCertificateManager.getRootCaPemString()
                        val res = RootCaInstaller.install(this@PourDataVpnService, cert, pem)
                        if (res.success) {
                            container.caCertificateManager.invalidateUpstreamSslCache()
                        }
                        isSystemCaVerified = res.success
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun startPacketLoop() {
        val tunFd = vpnInterface ?: return
        val container = PourDataApplication.container
        val input = FileInputStream(tunFd.fileDescriptor)
        val output = FileOutputStream(tunFd.fileDescriptor)

        val ioDisp = vpnIoDispatcher ?: Dispatchers.IO

        val forwarder = DnsUpstreamForwarder(
            primaryDnsProvider = { container.settingsRepository.settings.value.upstreamDns.ifBlank { "1.1.1.1" } },
            fallbackDns = "8.8.8.8",
            protectSocket = { socket -> protect(socket) },
            protectTcpSocket = { socket -> protect(socket) },
            systemDnsServersProvider = { systemDnsServers },
            ipv6EnabledProvider = { ipv6Enabled }
        )

        tcpRelayManager?.closeAll()
        udpRelayManager?.closeAll()
        udpFlowCache.clear()
        val tcpRelay = TcpRelayManager(
            scope = serviceScope,
            protectSocket = { socket -> protect(socket) },
            writeTunPacket = { pkt -> writeTunPacket(output, pkt) },
            upstreamDnsProvider = { container.settingsRepository.settings.value.upstreamDns.ifBlank { "1.1.1.1" } },
            localProxyPortProvider = { localProxyServer?.localPort ?: 0 },
            registerProxyMeta = { clientPort, targetHost, targetPort, appPkg ->
                localProxyServer?.registerConnectionMeta(clientPort, targetHost, targetPort, appPkg)
            },
            shouldInterceptPort = { port, _, mitmBypass ->
                !isPaused &&
                    container.settingsRepository.settings.value.deepOptimizationEnabled &&
                    !mitmBypass &&
                    (port == PORT_HTTP || port == PORT_HTTPS)
            },
            handleTcpDnsQuery = { queryBytes, appPkg ->
                processDnsQuery(
                    dnsPayload = queryBytes,
                    appPackage = appPkg,
                    settings = container.settingsRepository.settings.value,
                    forwarder = forwarder,
                    preferTcp = true
                )
            },
            ioDispatcher = ioDisp
        )
        val udpRelay = UdpRelayManager(
            scope = serviceScope,
            protectSocket = { socket -> protect(socket) },
            writeTunPacket = { pkt -> writeTunPacket(output, pkt) },
            ioDispatcher = ioDisp
        )
        tcpRelayManager = tcpRelay
        udpRelayManager = udpRelay

        packetLoopJob?.cancel()
        packetLoopJob = serviceScope.launch(ioDisp) {
            val buffer = ByteArray(VPN_MTU)
            while (isActive) {
                val length = try {
                    input.read(buffer)
                } catch (_: IOException) {
                    break
                }
                if (length <= 0) continue

                val packetInfo = IpPacketParser.parse(buffer, length) ?: continue
                val settings = container.settingsRepository.settings.value

                // For UDP packets, resolve UID & MITM bypass decision once per 5-tuple and cache it
                // so intermittent AppUidResolver misses never flip a bypassed QUIC session mid-stream.
                var cachedUdpDecision: UdpFlowDecision? = null
                var cachedTcpSessionInfo: Pair<String, Boolean>? = null
                val appPackage: String = if (packetInfo.protocol == PROTO_UDP) {
                    val srcIp = packetInfo.srcAddress.hostAddress ?: ""
                    val dstIp = packetInfo.dstAddress.hostAddress ?: ""
                    val flowKey = UdpFlowKey(srcIp, packetInfo.srcPort, dstIp, packetInfo.dstPort)
                    val now = System.currentTimeMillis()
                    val existing = udpFlowCache[flowKey]
                    if (existing != null && now - existing.lastSeenMs <= UDP_FLOW_CACHE_TTL_MS) {
                        existing.lastSeenMs = now
                        cachedUdpDecision = existing
                        existing.appPackage
                    } else {
                        val resolvedPkg = appUidResolver.resolvePackageName(
                            protocol = packetInfo.protocol,
                            srcAddress = packetInfo.srcAddress,
                            srcPort = packetInfo.srcPort,
                            dstAddress = packetInfo.dstAddress,
                            dstPort = packetInfo.dstPort
                        )
                        val rule = appRulesCache[resolvedPkg]
                        val bypass = (rule?.mitmBypass == true) ||
                            container.certPinningBypassManager.shouldBypassTls(resolvedPkg, null)
                        val decision = UdpFlowDecision(resolvedPkg, bypass, now)
                        if (udpFlowCache.size >= MAX_UDP_FLOW_CACHE_SIZE) {
                            evictStaleUdpFlows(now)
                        }
                        udpFlowCache[flowKey] = decision
                        cachedUdpDecision = decision
                        resolvedPkg
                    }
                } else if (packetInfo.protocol == PROTO_TCP &&
                    ((packetInfo.tcpFlags and TCP_SYN) == 0 || (packetInfo.tcpFlags and TCP_ACK) != 0)
                ) {
                    val existingInfo = tcpRelay.getSessionAppInfo(packetInfo)
                    if (existingInfo != null) {
                        cachedTcpSessionInfo = existingInfo
                        existingInfo.first
                    } else {
                        appUidResolver.resolvePackageName(
                            protocol = packetInfo.protocol,
                            srcAddress = packetInfo.srcAddress,
                            srcPort = packetInfo.srcPort,
                            dstAddress = packetInfo.dstAddress,
                            dstPort = packetInfo.dstPort
                        )
                    }
                } else {
                    appUidResolver.resolvePackageName(
                        protocol = packetInfo.protocol,
                        srcAddress = packetInfo.srcAddress,
                        srcPort = packetInfo.srcPort,
                        dstAddress = packetInfo.dstAddress,
                        dstPort = packetInfo.dstPort
                    )
                }

                val appRule = appRulesCache[appPackage]
                if (appRule != null && appRule.meteredOnly && appUidResolver.isActiveNetworkMetered()) {
                    container.statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = packetInfo.dstAddress.hostAddress ?: "unknown",
                        action = "BLOCKED",
                        reason = "Metered firewall",
                        requestsDelta = 1L
                    )
                    continue
                }

                // Intercept UDP DNS (port 53)
                if (packetInfo.protocol == PROTO_UDP && packetInfo.dstPort == PORT_DNS && packetInfo.payloadLength > 0) {
                    val dnsPayload = buffer.copyOfRange(
                        packetInfo.payloadOffset,
                        packetInfo.payloadOffset + packetInfo.payloadLength
                    )
                    val query = DnsPacket.parseQuery(dnsPayload)
                    if (query != null) {
                        val immediateResp = buildImmediateDnsResponse(query, appPackage, settings)
                        if (immediateResp != null) {
                            val responsePacket = IpPacketParser.buildUdpResponsePacket(packetInfo, immediateResp)
                            writeTunPacket(output, responsePacket)
                            continue
                        } else {
                            serviceScope.launch(ioDisp) {
                                val upstreamResponse = forwarder.forwardUdpQuery(dnsPayload)
                                    ?: forwarder.forwardTcpQuery(dnsPayload)?.let {
                                        forwarder.clampResponseForUdp(it, query)
                                    }
                                if (upstreamResponse != null) {
                                    recordDnsAnswers(upstreamResponse)
                                    val responsePacket = IpPacketParser.buildUdpResponsePacket(packetInfo, upstreamResponse)
                                    writeTunPacket(output, responsePacket)
                                }
                            }
                            continue
                        }
                    }
                }

                // Fast-reject Private DNS DoT probes directed to our internal virtual DNS (PCAPdroid model)
                val dstHost = packetInfo.dstAddress.hostAddress
                if (packetInfo.protocol == PROTO_TCP && packetInfo.dstPort == PORT_DOT &&
                    (dstHost == VIRTUAL_DNS_IPV4 || dstHost == VIRTUAL_DNS_IPV6)
                ) {
                    sendTcpRst(output, packetInfo)
                    continue
                }

                // Block external DNS-over-TLS (TCP port 853) and DNS-over-QUIC (UDP port 853) when enabled
                if (packetInfo.dstPort == PORT_DOT &&
                    settings.dnsAdBlockerEnabled && settings.blockDohDot && !isPaused
                ) {
                    if (packetInfo.protocol == PROTO_TCP) {
                        sendTcpRst(output, packetInfo)
                        container.statsRepository.recordEvent(
                            appPackage = appPackage,
                            host = dstHost ?: "dot",
                            action = "BLOCKED",
                            reason = "DoT blocked (port 853)",
                            requestsDelta = 1L
                        )
                        continue
                    } else if (packetInfo.protocol == PROTO_UDP) {
                        // Silently drop DoQ (UDP/853)
                        container.statsRepository.recordEvent(
                            appPackage = appPackage,
                            host = dstHost ?: "doq",
                            action = "BLOCKED",
                            reason = "DoQ blocked (UDP port 853)",
                            requestsDelta = 1L
                        )
                        continue
                    }
                }

                // Silently drop blocked QUIC (UDP port 443) in Deep Optimization mode so browsers fall back
                // cleanly to HTTP/2 over TCP without ECONNREFUSED -> ERR_QUIC_PROTOCOL_ERROR.
                if (packetInfo.protocol == PROTO_UDP && packetInfo.dstPort == PORT_HTTPS &&
                    settings.deepOptimizationEnabled && settings.dropQuicInDeepMode && !isPaused
                ) {
                    val isMitmBypass = cachedUdpDecision?.isMitmBypass
                        ?: ((appRule?.mitmBypass == true) ||
                            container.certPinningBypassManager.shouldBypassTls(appPackage, null))
                    if (!isMitmBypass) {
                        continue
                    }
                }

                // Relay TCP & UDP traffic through protected sockets
                when (packetInfo.protocol) {
                    PROTO_TCP -> {
                        val mitmBypass = cachedTcpSessionInfo?.second
                            ?: ((appRule?.mitmBypass == true) ||
                                container.certPinningBypassManager.shouldBypassTls(appPackage, null))
                        tcpRelay.handlePacket(packetInfo, buffer, appPackage, mitmBypass)
                    }
                    PROTO_UDP -> udpRelay.handlePacket(packetInfo, buffer)
                }
            }
        }
    }

    private fun buildImmediateDnsResponse(
        query: com.pourdata.app.dns.ParsedDnsQuery,
        appPackage: String,
        settings: AppSettings
    ): ByteArray? {
        val container = PourDataApplication.container
        val decision = if (settings.dnsAdBlockerEnabled && !isPaused) {
            container.dnsSinkholeEngine.isBlocked(query.question.name, settings.blockDohDot)
        } else {
            null
        }
        if (decision != null && decision.blocked) {
            container.statsRepository.recordEvent(
                appPackage = appPackage,
                host = query.question.name,
                action = "BLOCKED",
                reason = if (decision.isDohEndpoint) "DoH endpoint blocked" else "DNS sinkhole (${decision.matchedRule ?: "rule"})",
                bytesSaved = 18_432L,
                latencySavedMs = 35L,
                trackersDelta = 1L,
                requestsDelta = 1L
            )
            return DnsPacket.buildSinkholeResponse(query)
        }
        if (settings.deepOptimizationEnabled &&
            settings.dropQuicInDeepMode &&
            !isPaused &&
            (query.question.qType == DnsPacket.TYPE_HTTPS || query.question.qType == DnsPacket.TYPE_SVCB)
        ) {
            return DnsPacket.buildEmptyNoErrorResponse(query)
        }
        return null
    }

    private fun processDnsQuery(
        dnsPayload: ByteArray,
        appPackage: String,
        settings: AppSettings,
        forwarder: DnsUpstreamForwarder,
        preferTcp: Boolean
    ): ByteArray? {
        val query = DnsPacket.parseQuery(dnsPayload)
        if (query != null) {
            val immediate = buildImmediateDnsResponse(query, appPackage, settings)
            if (immediate != null) return immediate
        }
        val response = if (preferTcp) {
            forwarder.forwardTcpQuery(dnsPayload) ?: forwarder.forwardUdpQuery(dnsPayload)
        } else {
            forwarder.forwardUdpQuery(dnsPayload) ?: forwarder.forwardTcpQuery(dnsPayload)?.let {
                forwarder.clampResponseForUdp(it, query)
            }
        }
        if (response != null) {
            recordDnsAnswers(response)
        }
        return response
    }

    private fun recordDnsAnswers(responseBytes: ByteArray) {
        val (host, addrs) = DnsPacket.extractResolvedAddresses(responseBytes) ?: return
        if (resolvedHostIps.size >= MAX_RESOLVED_HOST_IPS && !resolvedHostIps.containsKey(host)) {
            val it = resolvedHostIps.keys.iterator()
            var removed = 0
            while (it.hasNext() && removed < MAX_RESOLVED_HOST_IPS / 4) {
                it.next()
                it.remove()
                removed++
            }
        }
        val existing = resolvedHostIps[host]
        val merged = if (existing.isNullOrEmpty()) {
            addrs.distinct()
        } else {
            (existing + addrs).distinct()
        }
        resolvedHostIps[host] = merged
    }

    private fun resolveHostCandidates(host: String): List<InetAddress> {
        val trimmed = host.trim()
        if (trimmed.isBlank() || trimmed.contains(':') || trimmed.all { it.isDigit() || it == '.' }) {
            return emptyList()
        }
        val cached = resolvedHostIps[trimmed.lowercase()]
        if (!cached.isNullOrEmpty()) {
            val filtered = cached.filter { ipv6Enabled || it !is Inet6Address }
            if (filtered.isNotEmpty()) {
                return filtered
            }
        }
        return runCatching { InetAddress.getAllByName(trimmed).toList() }
            .getOrDefault(emptyList())
            .filter { ipv6Enabled || it !is java.net.Inet6Address }
    }

    private fun captureSystemDnsServers(): List<String> {
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
            val activeNetwork = cm.activeNetwork ?: return emptyList()
            val linkProps = cm.getLinkProperties(activeNetwork) ?: return emptyList()
            linkProps.dnsServers
                .mapNotNull { it.hostAddress?.substringBefore('%') }
                .filter { it.isNotBlank() && it != VIRTUAL_DNS_IPV4 && it != VIRTUAL_DNS_IPV6 }
                .distinct()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun sendTcpRst(output: FileOutputStream, packetInfo: IpPacketInfo) {
        if ((packetInfo.tcpFlags and TCP_RST) != 0) return
        val hasAck = (packetInfo.tcpFlags and TCP_ACK) != 0
        val rstPacket = if (hasAck) {
            IpPacketParser.buildTcpPacket(
                ipVersion = packetInfo.ipVersion,
                srcAddress = packetInfo.dstAddress,
                dstAddress = packetInfo.srcAddress,
                srcPort = packetInfo.dstPort,
                dstPort = packetInfo.srcPort,
                seq = packetInfo.tcpAck,
                ack = 0L,
                flags = TCP_RST,
                window = 0
            )
        } else {
            val lenAdvance = packetInfo.payloadLength +
                (if ((packetInfo.tcpFlags and TCP_SYN) != 0) 1L else 0L) +
                (if ((packetInfo.tcpFlags and TCP_FIN) != 0) 1L else 0L)
            IpPacketParser.buildTcpPacket(
                ipVersion = packetInfo.ipVersion,
                srcAddress = packetInfo.dstAddress,
                dstAddress = packetInfo.srcAddress,
                srcPort = packetInfo.dstPort,
                dstPort = packetInfo.srcPort,
                seq = 0L,
                ack = (packetInfo.tcpSeq + lenAdvance) and 0xFFFF_FFFFL,
                flags = TCP_RST or TCP_ACK,
                window = 0
            )
        }
        writeTunPacket(output, rstPacket)
    }

    private fun hasActiveIpv6Connectivity(): Boolean {
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
            val activeNetwork = cm.activeNetwork ?: return false
            val linkProps = cm.getLinkProperties(activeNetwork) ?: return false
            val hasGlobalIpv6Addr = linkProps.linkAddresses.any { linkAddr ->
                val addr = linkAddr.address
                if (addr !is Inet6Address ||
                    addr.isLinkLocalAddress ||
                    addr.isLoopbackAddress ||
                    addr.isMulticastAddress ||
                    addr.isAnyLocalAddress
                ) {
                    false
                } else {
                    val addrBytes = addr.address
                    addrBytes.isNotEmpty() && (addrBytes[0].toInt() and 0xFE) != 0xFC
                }
            }
            if (!hasGlobalIpv6Addr) return false
            linkProps.routes.any { route ->
                route.isDefaultRoute && route.destination.address is Inet6Address
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun evictStaleUdpFlows(now: Long) {
        val it = udpFlowCache.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (now - entry.value.lastSeenMs > UDP_FLOW_CACHE_TTL_MS) {
                it.remove()
            }
        }
        if (udpFlowCache.size >= MAX_UDP_FLOW_CACHE_SIZE) {
            udpFlowCache.clear()
        }
    }

    private fun writeTunPacket(output: FileOutputStream, packet: ByteArray) {
        synchronized(writeLock) {
            try {
                output.write(packet)
            } catch (_: IOException) {
            }
        }
    }

    private fun startNotificationUpdater() {
        notificationJob?.cancel()
        notificationJob = serviceScope.launch {
            while (isActive) {
                delay(2000L)
                refreshNotification()
            }
        }
    }

    private fun refreshNotification() {
        val container = PourDataApplication.container
        val stats = container.statsRepository.sessionStats.value
        val activeSessions = (tcpRelayManager?.activeSessionCount() ?: 0) +
            (udpRelayManager?.activeSessionCount() ?: 0)
        val privateDns = PrivateDnsDetector.detect(this)
        val currentMode = if (container.settingsRepository.settings.value.deepOptimizationEnabled) {
            VpnMode.DEEP_OPTIMIZATION
        } else {
            VpnMode.DNS_ONLY
        }
        VpnStateHolder.update {
            it.copy(
                mode = currentMode,
                activeSessions = activeSessions,
                privateDnsStatus = privateDns
            )
        }
        val status = VpnStateHolder.status.value
        notificationManager.updateNotification(
            status = status,
            bytesSaved = stats.bytesSaved,
            trackersBlocked = stats.trackersBlocked.toInt()
        )
    }

    private fun stopVpn() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        notificationJob?.cancel()
        notificationJob = null
        rulesObserverJob?.cancel()
        rulesObserverJob = null

        tcpRelayManager?.closeAll()
        tcpRelayManager = null
        udpRelayManager?.closeAll()
        udpRelayManager = null
        udpFlowCache.clear()
        resolvedHostIps.clear()
        systemDnsServers = emptyList()
        ipv6Enabled = false
        isSystemCaVerified = false

        localProxyServer?.stop()
        localProxyServer = null

        vpnIoDispatcher?.close()
        vpnIoDispatcher = null

        try {
            vpnInterface?.close()
        } catch (_: IOException) {
        }
        vpnInterface = null

        VpnStateHolder.update {
            it.copy(
                isRunning = false,
                isPaused = false,
                activeSessions = 0,
                proxyPort = 0
            )
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val VPN_MTU = 10000
        private const val VIRTUAL_IPV4_ADDR = "10.215.173.1"
        private const val VIRTUAL_IPV6_ADDR = "fd00:1:fd00:1:fd00:1:fd00:1"
        private const val VIRTUAL_DNS_IPV4 = "10.215.173.2"
        private const val VIRTUAL_DNS_IPV6 = "fd00:1:fd00:1:fd00:1:fd00:2"
        private const val UDP_FLOW_CACHE_TTL_MS = 120_000L
        private const val MAX_UDP_FLOW_CACHE_SIZE = 2048
        private const val MAX_RESOLVED_HOST_IPS = 512
    }
}
