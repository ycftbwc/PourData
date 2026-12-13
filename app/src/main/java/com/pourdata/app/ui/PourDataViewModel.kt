package com.pourdata.app.ui

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.pourdata.app.PourDataApplication
import com.pourdata.app.data.AppRuleEntity
import com.pourdata.app.data.AppSettings
import com.pourdata.app.data.BypassHostEntity
import com.pourdata.app.data.ConnectionLogEntity
import com.pourdata.app.data.DailyStatEntity
import com.pourdata.app.data.DomainRuleEntity
import com.pourdata.app.data.FilterListEntity
import com.pourdata.app.data.SessionStats
import com.pourdata.app.data.TopSavingItem
import com.pourdata.app.proxy.RootCaInstaller
import com.pourdata.app.vpn.PrivateDnsDetector
import com.pourdata.app.vpn.PrivateDnsStatus
import com.pourdata.app.vpn.VpnStateHolder
import com.pourdata.app.vpn.VpnStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.io.File

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystem: Boolean
)

class PourDataViewModel(application: Application) : AndroidViewModel(application) {

    private val container = (application as PourDataApplication).container
    private val db = container.database

    val vpnStatus: StateFlow<VpnStatus> = VpnStateHolder.status

    val settings: StateFlow<AppSettings> = container.settingsRepository.settings

    val sessionStats: StateFlow<SessionStats> = container.statsRepository.sessionStats

    val last14Days: StateFlow<List<DailyStatEntity>> = container.statsRepository.last14Days
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val recentLogs: StateFlow<List<ConnectionLogEntity>> = container.statsRepository.recentLogs
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    val totalLogCount: StateFlow<Int> = container.statsRepository.totalLogCount
        .stateIn(viewModelScope, SharingStarted.Eagerly, 0)

    val topApps: StateFlow<List<TopSavingItem>> = container.statsRepository.topApps
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val topDomains: StateFlow<List<TopSavingItem>> = container.statsRepository.topDomains
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val bypassHosts: StateFlow<List<BypassHostEntity>> = container.statsRepository.bypassHosts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val appRules: StateFlow<List<AppRuleEntity>> = container.statsRepository.appRules
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val domainRules: StateFlow<List<DomainRuleEntity>> = container.statsRepository.domainRules
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val filterLists: StateFlow<List<FilterListEntity>> = container.statsRepository.filterLists
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _caCertInstalled = MutableStateFlow(false)
    val caCertInstalled: StateFlow<Boolean> = _caCertInstalled.asStateFlow()

    private val _userCaInstalled = MutableStateFlow(false)
    val userCaInstalled: StateFlow<Boolean> = _userCaInstalled.asStateFlow()

    private val _systemCaInstalled = MutableStateFlow(false)
    val systemCaInstalled: StateFlow<Boolean> = _systemCaInstalled.asStateFlow()

    private val _caFingerprint = MutableStateFlow("")
    val caFingerprint: StateFlow<String> = _caFingerprint.asStateFlow()

    private val _cacheSizeBytes = MutableStateFlow(0L)
    val cacheSizeBytes: StateFlow<Long> = _cacheSizeBytes.asStateFlow()

    private val _blocklistDomainCount = MutableStateFlow(0)
    val blocklistDomainCount: StateFlow<Int> = _blocklistDomainCount.asStateFlow()

    private val _privateDnsStatus = MutableStateFlow(PrivateDnsDetector.detect(application))
    val privateDnsStatus: StateFlow<PrivateDnsStatus> = _privateDnsStatus.asStateFlow()

    private val _localCdnMappingCount = MutableStateFlow(0)
    val localCdnMappingCount: StateFlow<Int> = _localCdnMappingCount.asStateFlow()

    private val _localCdnHostCount = MutableStateFlow(0)
    val localCdnHostCount: StateFlow<Int> = _localCdnHostCount.asStateFlow()

    private val _caExportFeedback = MutableStateFlow<String?>(null)
    val caExportFeedback: StateFlow<String?> = _caExportFeedback.asStateFlow()

    private val _rootAvailable = MutableStateFlow<Boolean?>(null)
    val rootAvailable: StateFlow<Boolean?> = _rootAvailable.asStateFlow()

    private val _rootCheckInProgress = MutableStateFlow(false)
    val rootCheckInProgress: StateFlow<Boolean> = _rootCheckInProgress.asStateFlow()

    private val _rootInstallInProgress = MutableStateFlow(false)
    val rootInstallInProgress: StateFlow<Boolean> = _rootInstallInProgress.asStateFlow()

    private val _rootInstallResult = MutableStateFlow<RootCaInstaller.InstallResult?>(null)
    val rootInstallResult: StateFlow<RootCaInstaller.InstallResult?> = _rootInstallResult.asStateFlow()

    private val _browserRestartFeedback = MutableStateFlow<String?>(null)
    val browserRestartFeedback: StateFlow<String?> = _browserRestartFeedback.asStateFlow()

    init {
        refreshCaStatus()
        refreshPrivateDnsStatus()
        refreshInstalledApps()
        viewModelScope.launch(Dispatchers.IO) {
            _cacheSizeBytes.value = container.localResponseCache.sizeBytes()
            _blocklistDomainCount.value = container.dnsSinkholeEngine.blocklistSize()
            _localCdnMappingCount.value = container.localCdnEngine.mappingCount()
            _localCdnHostCount.value = container.localCdnEngine.supportedHostCount()
        }
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        container.settingsRepository.update(transform)
    }

    fun upsertAppRule(rule: AppRuleEntity) {
        viewModelScope.launch(Dispatchers.IO) {
            db.appRuleDao().upsert(rule)
            container.reloadRulesAsync()
        }
    }

    fun addWhitelistDomain(domain: String) {
        val clean = domain.trim().lowercase()
        if (clean.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            db.domainRuleDao().upsert(
                DomainRuleEntity(
                    domain = clean,
                    isWhitelisted = true,
                    createdAtMs = System.currentTimeMillis()
                )
            )
            container.reloadRulesAsync()
        }
    }

    fun removeWhitelistDomain(domain: String) {
        viewModelScope.launch(Dispatchers.IO) {
            db.domainRuleDao().delete(domain)
            container.reloadRulesAsync()
        }
    }

    fun removeBypassHost(key: String) {
        viewModelScope.launch(Dispatchers.IO) {
            db.bypassHostDao().deleteByKey(key)
            container.reloadRulesAsync()
        }
    }

    fun clearBypassHosts(type: String? = null) {
        viewModelScope.launch(Dispatchers.IO) {
            if (type == null) {
                db.bypassHostDao().clearAll()
                container.cloudflareBypassDetector.clearCache()
                container.certPinningBypassManager.clearDetectedEntries()
            } else {
                db.bypassHostDao().clearByType(type)
                if (type == "CLOUDFLARE") container.cloudflareBypassDetector.clearCache()
                if (type == "CERT_PINNING") container.certPinningBypassManager.clearDetectedEntries()
            }
        }
    }

    fun clearLogs() {
        viewModelScope.launch(Dispatchers.IO) {
            db.connectionLogDao().clearAll()
        }
    }

    fun clearHttpCache() {
        viewModelScope.launch(Dispatchers.IO) {
            container.localResponseCache.clear()
            _cacheSizeBytes.value = container.localResponseCache.sizeBytes()
        }
    }

    fun refreshPrivateDnsStatus() {
        _privateDnsStatus.value = PrivateDnsDetector.detect(getApplication())
    }

    fun refreshCaStatus() {
        viewModelScope.launch(Dispatchers.IO) {
            val userInstalled = container.caCertificateManager.isUserCaInstalled()
            val cert = container.caCertificateManager.getRootCaCertificate()
            val shouldCheckSystem = _rootAvailable.value == true ||
                container.settingsRepository.settings.value.rootCaAutoInstallEnabled
            val systemInstalled = if (shouldCheckSystem) {
                RootCaInstaller.isInstalledInZygote(cert)
            } else {
                false
            }
            _userCaInstalled.value = userInstalled
            _systemCaInstalled.value = systemInstalled
            _caCertInstalled.value = userInstalled || systemInstalled
            _caFingerprint.value = container.caCertificateManager.getRootCaFingerprintSha256()
        }
        refreshPrivateDnsStatus()
    }

    fun exportCaCert(): File? {
        return container.caCertificateManager.exportRootCaPem()
    }

    fun exportCaCertToUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val result = try {
                val pemFile = container.caCertificateManager.exportRootCaPem()
                val bytes = pemFile?.readBytes()
                if (bytes != null && bytes.isNotEmpty()) {
                    getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                    }
                    "Saved pourdata-ca.crt successfully. Now tap 'Install Certificate (Settings)' below."
                } else {
                    "Failed to read Root CA certificate."
                }
            } catch (e: Exception) {
                "Failed to save CA certificate: ${e.message ?: "unknown error"}"
            }
            _caExportFeedback.value = result
        }
    }

    fun checkRootAvailability(force: Boolean = false) {
        if (!force && _rootAvailable.value != null) return
        if (_rootCheckInProgress.value) return
        viewModelScope.launch {
            _rootCheckInProgress.value = true
            try {
                val available = RootCaInstaller.isRootAvailable()
                _rootAvailable.value = available
                if (available) {
                    refreshCaStatus()
                }
            } finally {
                _rootCheckInProgress.value = false
            }
        }
    }

    fun installCaWithRoot() {
        if (_rootInstallInProgress.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _rootInstallInProgress.value = true
            _rootInstallResult.value = null
            try {
                val cert = container.caCertificateManager.getRootCaCertificate()
                val pem = container.caCertificateManager.getRootCaPemString()
                val result = RootCaInstaller.install(getApplication(), cert, pem)
                _rootInstallResult.value = result
                if (result.success) {
                    container.settingsRepository.update {
                        it.copy(
                            rootCaAutoInstallEnabled = true,
                            caCertInstalledConfirmed = true
                        )
                    }
                    _userCaInstalled.value = container.caCertificateManager.isUserCaInstalled()
                    _systemCaInstalled.value = true
                    _caCertInstalled.value = true
                    refreshCaStatus()
                }
            } catch (e: Exception) {
                _rootInstallResult.value = RootCaInstaller.InstallResult(
                    success = false,
                    message = "Root install error: ${e.message ?: "unknown error"}"
                )
            } finally {
                _rootInstallInProgress.value = false
            }
        }
    }

    fun restartBrowsers() {
        viewModelScope.launch(Dispatchers.IO) {
            val ok = RootCaInstaller.restartBrowsersWithRoot()
            _browserRestartFeedback.value = if (ok) {
                "Browsers force-stopped. Reopen Chrome/browsers to load the new CA."
            } else {
                "Failed to force-stop browsers via root."
            }
        }
    }

    fun triggerFilterListUpdate() {
        com.pourdata.app.rules.FilterListUpdateWorker.runNow(getApplication())
    }

    fun toggleFilterList(listId: String, enabled: Boolean) {
        val list = filterLists.value.find { it.id == listId } ?: return
        toggleFilterList(list, enabled)
    }

    fun toggleFilterList(list: FilterListEntity, enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            db.filterListDao().upsert(list.copy(enabled = enabled))
            val cachedDomains = com.pourdata.app.rules.FilterListUpdateWorker.loadCachedDomains(getApplication())
            container.dnsSinkholeEngine.loadBlocklist(cachedDomains)
            _blocklistDomainCount.value = container.dnsSinkholeEngine.blocklistSize()
        }
    }

    fun exportSettingsJson(): String {
        return container.settingsRepository.exportToJson()
    }

    fun importSettingsJson(json: String): Boolean {
        return container.settingsRepository.importFromJson(json)
    }

    fun refreshInstalledApps() {
        viewModelScope.launch(Dispatchers.IO) {
            val pm = getApplication<Application>().packageManager
            val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { appInfo ->
                    val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val label = pm.getApplicationLabel(appInfo).toString()
                    InstalledAppInfo(
                        packageName = appInfo.packageName,
                        label = label,
                        isSystem = isSystem
                    )
                }
                .sortedBy { it.label.lowercase() }
            _installedApps.value = apps
        }
    }
}
