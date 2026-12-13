package com.pourdata.app.vpn

import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.pourdata.app.PourDataApplication
import com.pourdata.app.data.AppRuleEntity
import com.pourdata.app.dns.DnsPacket
import com.pourdata.app.dns.DnsUpstreamForwarder
import com.pourdata.app.proxy.LocalTlsProxyServer
import com.pourdata.app.proxy.RootCaInstaller
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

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

    private val appRulesCache = ConcurrentHashMap<String, AppRuleEntity>()
    private val writeLock = Any()

    @Volatile
    private var isPaused: Boolean = false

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

        val builder = Builder()
            .setSession("PourData")
            .setMtu(1500)
            .addAddress("10.215.173.1", 32)
            .addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("10.215.173.2")
            .addDnsServer("fd00:1:fd00:1:fd00:1:fd00:2")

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

        val proxy = LocalTlsProxyServer(
            settingsRepository = container.settingsRepository,
            statsRepository = container.statsRepository,
            caCertificateManager = container.caCertificateManager,
            cloudflareBypassDetector = container.cloudflareBypassDetector,
            certPinningBypassManager = container.certPinningBypassManager,
            httpTrafficOptimizer = container.createHttpTrafficOptimizer { socket -> protect(socket) },
            protectSocket = { socket -> protect(socket) }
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

        if (settings.deepOptimizationEnabled && settings.rootCaAutoInstallEnabled) {
            serviceScope.launch(Dispatchers.IO) {
                try {
                    val cert = container.caCertificateManager.getRootCaCertificate()
                    if (!RootCaInstaller.isInstalledInZygote(cert)) {
                        val pem = container.caCertificateManager.getRootCaPemString()
                        RootCaInstaller.install(this@PourDataVpnService, cert, pem)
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

        val forwarder = DnsUpstreamForwarder(
            primaryDns = container.settingsRepository.settings.value.upstreamDns.ifBlank { "1.1.1.1" },
            fallbackDns = "8.8.8.8",
            protectSocket = { socket -> protect(socket) },
            protectTcpSocket = { socket -> protect(socket) }
        )

        tcpRelayManager?.closeAll()
        udpRelayManager?.closeAll()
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
            }
        )
        val udpRelay = UdpRelayManager(
            scope = serviceScope,
            protectSocket = { socket -> protect(socket) },
            writeTunPacket = { pkt -> writeTunPacket(output, pkt) }
        )
        tcpRelayManager = tcpRelay
        udpRelayManager = udpRelay

        packetLoopJob?.cancel()
        packetLoopJob = serviceScope.launch {
            val buffer = ByteArray(32767)
            while (isActive) {
                val length = try {
                    input.read(buffer)
                } catch (_: IOException) {
                    break
                }
                if (length <= 0) continue

                val packetInfo = IpPacketParser.parse(buffer, length) ?: continue
                val appPackage = appUidResolver.resolvePackageName(
                    protocol = packetInfo.protocol,
                    srcAddress = packetInfo.srcAddress,
                    srcPort = packetInfo.srcPort,
                    dstAddress = packetInfo.dstAddress,
                    dstPort = packetInfo.dstPort
                )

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

                val settings = container.settingsRepository.settings.value

                // Intercept UDP DNS (port 53)
                if (packetInfo.protocol == PROTO_UDP && packetInfo.dstPort == PORT_DNS && packetInfo.payloadLength > 0) {
                    val dnsPayload = buffer.copyOfRange(
                        packetInfo.payloadOffset,
                        packetInfo.payloadOffset + packetInfo.payloadLength
                    )
                    val query = DnsPacket.parseQuery(dnsPayload)
                    if (query != null) {
                        val decision = if (settings.dnsAdBlockerEnabled && !isPaused) {
                            container.dnsSinkholeEngine.isBlocked(query.question.name, settings.blockDohDot)
                        } else {
                            null
                        }

                        if (decision != null && decision.blocked) {
                            val sinkholeResponse = DnsPacket.buildSinkholeResponse(query)
                            val responsePacket = IpPacketParser.buildUdpResponsePacket(packetInfo, sinkholeResponse)
                            writeTunPacket(output, responsePacket)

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
                            continue
                        } else if (
                            settings.deepOptimizationEnabled &&
                            settings.dropQuicInDeepMode &&
                            !isPaused &&
                            (query.question.qType == DnsPacket.TYPE_HTTPS || query.question.qType == DnsPacket.TYPE_SVCB)
                        ) {
                            val emptyResponse = DnsPacket.buildEmptyNoErrorResponse(query)
                            val responsePacket = IpPacketParser.buildUdpResponsePacket(packetInfo, emptyResponse)
                            writeTunPacket(output, responsePacket)
                            continue
                        } else {
                            // Forward DNS query to upstream
                            serviceScope.launch {
                                val upstreamResponse = forwarder.forwardUdpQuery(dnsPayload)
                                    ?: forwarder.forwardTcpQuery(dnsPayload)
                                if (upstreamResponse != null) {
                                    val responsePacket = IpPacketParser.buildUdpResponsePacket(packetInfo, upstreamResponse)
                                    writeTunPacket(output, responsePacket)
                                }
                            }
                            continue
                        }
                    }
                }

                // Block DNS-over-TLS (TCP port 853)
                if (packetInfo.protocol == PROTO_TCP && packetInfo.dstPort == PORT_DOT &&
                    settings.dnsAdBlockerEnabled && settings.blockDohDot && !isPaused
                ) {
                    val rstPacket = IpPacketParser.buildTcpPacket(
                        ipVersion = packetInfo.ipVersion,
                        srcAddress = packetInfo.dstAddress,
                        dstAddress = packetInfo.srcAddress,
                        srcPort = packetInfo.dstPort,
                        dstPort = packetInfo.srcPort,
                        seq = 0L,
                        ack = (packetInfo.tcpSeq + packetInfo.payloadLength + if ((packetInfo.tcpFlags and TCP_SYN) != 0) 1L else 0L) and 0xFFFF_FFFFL,
                        flags = TCP_RST or TCP_ACK,
                        window = 0
                    )
                    writeTunPacket(output, rstPacket)
                    container.statsRepository.recordEvent(
                        appPackage = appPackage,
                        host = packetInfo.dstAddress.hostAddress ?: "dot",
                        action = "BLOCKED",
                        reason = "DoT blocked (port 853)",
                        requestsDelta = 1L
                    )
                    continue
                }

                // Drop QUIC (UDP port 443) selectively in Deep Optimization mode so HTTP/3 falls back to HTTP/2 over TCP
                if (packetInfo.protocol == PROTO_UDP && packetInfo.dstPort == PORT_HTTPS &&
                    settings.deepOptimizationEnabled && settings.dropQuicInDeepMode && !isPaused
                ) {
                    val isMitmBypass = (appRule?.mitmBypass == true) ||
                        container.certPinningBypassManager.shouldBypassTls(appPackage, null)
                    if (!isMitmBypass) {
                        IpPacketParser.buildIcmpUnreachablePacket(packetInfo, buffer, length)?.let { icmp ->
                            writeTunPacket(output, icmp)
                        }
                        continue
                    }
                }

                // Relay TCP & UDP traffic through protected sockets
                when (packetInfo.protocol) {
                    PROTO_TCP -> {
                        val mitmBypass = (appRule?.mitmBypass == true) ||
                            container.certPinningBypassManager.shouldBypassTls(appPackage, null)
                        tcpRelay.handlePacket(packetInfo, buffer, appPackage, mitmBypass)
                    }
                    PROTO_UDP -> udpRelay.handlePacket(packetInfo, buffer)
                }
            }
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

        localProxyServer?.stop()
        localProxyServer = null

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
}
