package com.pourdata.app

import android.app.Application
import android.content.Context
import com.pourdata.app.cloudflare.CertPinningBypassManager
import com.pourdata.app.cloudflare.CloudflareBypassDetector
import com.pourdata.app.cloudflare.PinBypassKey
import com.pourdata.app.data.PourDataDatabase
import com.pourdata.app.data.SettingsRepository
import com.pourdata.app.data.StatsRepository
import com.pourdata.app.dns.DnsSinkholeEngine
import com.pourdata.app.localcdn.AndroidAssetProvider
import com.pourdata.app.localcdn.LocalCdnEngine
import com.pourdata.app.proxy.CaCertificateManager
import com.pourdata.app.proxy.HttpTrafficOptimizer
import com.pourdata.app.proxy.LocalResponseCache
import com.pourdata.app.rules.FilterListUpdateWorker
import com.pourdata.app.rules.HeaderOptimizer
import com.pourdata.app.rules.UrlTrackingParamStripper
import com.pourdata.app.rules.WebFontFilter
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File
import java.net.InetAddress
import java.net.Socket

class PourDataContainer(context: Context) {

    private val appContext: Context = context.applicationContext
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val database: PourDataDatabase by lazy {
        PourDataDatabase.getInstance(appContext)
    }

    val settingsRepository: SettingsRepository by lazy {
        SettingsRepository(appContext)
    }

    val statsRepository: StatsRepository by lazy {
        StatsRepository(database)
    }

    val dnsSinkholeEngine: DnsSinkholeEngine by lazy {
        DnsSinkholeEngine()
    }

    val cloudflareBypassDetector: CloudflareBypassDetector by lazy {
        CloudflareBypassDetector(
            onHostDetected = { host, reason ->
                statsRepository.recordBypassHost("CLOUDFLARE", host, "", reason)
            }
        )
    }

    val certPinningBypassManager: CertPinningBypassManager by lazy {
        CertPinningBypassManager(
            onPinDetected = { pkg, sni, reason ->
                statsRepository.recordBypassHost("CERT_PINNING", sni, pkg, reason)
            }
        )
    }

    val localCdnEngine: LocalCdnEngine by lazy {
        LocalCdnEngine(
            assetProvider = AndroidAssetProvider(appContext.assets),
            allowVersionFallback = { settingsRepository.settings.value.localCdnAllowVersionFallback }
        )
    }

    val webFontFilter: WebFontFilter by lazy {
        WebFontFilter()
    }

    val headerOptimizer: HeaderOptimizer by lazy {
        HeaderOptimizer()
    }

    val caCertificateManager: CaCertificateManager by lazy {
        CaCertificateManager(appContext)
    }

    val localResponseCache: LocalResponseCache by lazy {
        LocalResponseCache(File(appContext.cacheDir, "http_cache"))
    }

    fun createHttpTrafficOptimizer(
        protectSocket: (Socket) -> Boolean = { true },
        resolveAlternateIps: (String) -> List<InetAddress> = { emptyList() }
    ): HttpTrafficOptimizer {
        return HttpTrafficOptimizer(
            cloudflareBypassDetector = cloudflareBypassDetector,
            certPinningBypassManager = certPinningBypassManager,
            localCdnEngine = localCdnEngine,
            webFontFilter = webFontFilter,
            responseCache = localResponseCache,
            settingsRepository = settingsRepository,
            statsRepository = statsRepository,
            protectSocket = protectSocket,
            resolveAlternateIps = resolveAlternateIps,
            upstreamSslSocketFactoryProvider = { caCertificateManager.getUpstreamSslSocketFactory() },
            isHostBlocked = { host ->
                settingsRepository.settings.value.dnsAdBlockerEnabled &&
                    dnsSinkholeEngine.isBlocked(host, blockDoh = false).blocked
            }
        )
    }

    fun reloadRulesAsync() {
        ioScope.launch {
            val cachedDomains = FilterListUpdateWorker.loadCachedDomains(appContext)
            dnsSinkholeEngine.loadBlocklist(cachedDomains)

            val domainRules = database.domainRuleDao().getAll()
            val customBlocked = domainRules.filter { !it.isWhitelisted }.map { it.domain }
            if (customBlocked.isNotEmpty()) {
                dnsSinkholeEngine.addBlockedDomains(customBlocked)
            }
            val whitelist = domainRules.filter { it.isWhitelisted }.map { it.domain }
            dnsSinkholeEngine.setWhitelist(whitelist)

            val bypassHosts = database.bypassHostDao().getAll()
            val cloudflareHosts = bypassHosts
                .filter { it.type == "CLOUDFLARE" }
                .map { it.host }
            cloudflareBypassDetector.preloadBypassHosts(cloudflareHosts)

            val staleBrowserPins = bypassHosts.filter {
                it.type == "CERT_PINNING" &&
                    !certPinningBypassManager.isAutoPinRecordingAllowed(it.appPackage, true)
            }
            for (stale in staleBrowserPins) {
                database.bypassHostDao().deleteByKey(stale.key)
            }

            val pinEntries = bypassHosts
                .filter {
                    it.type == "CERT_PINNING" &&
                        certPinningBypassManager.isAutoPinRecordingAllowed(it.appPackage, true)
                }
                .map { PinBypassKey(appPackage = it.appPackage, sniHostname = it.host) }
            certPinningBypassManager.preloadEntries(pinEntries)

            statsRepository.seedDefaultFilterListsIfEmpty()

            runCatching {
                UrlTrackingParamStripper.loadFromAssets(appContext.assets)
            }

            runCatching {
                caCertificateManager.snapshotSystemRootsIfMissing()
            }
        }
    }
}

class PourDataApplication : Application() {

    lateinit var container: PourDataContainer

    companion object {
        lateinit var instance: PourDataApplication
            private set

        val container: PourDataContainer
            get() = instance.container
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        container = PourDataContainer(this)
        container.reloadRulesAsync()
        FilterListUpdateWorker.schedulePeriodic(this)
    }
}
