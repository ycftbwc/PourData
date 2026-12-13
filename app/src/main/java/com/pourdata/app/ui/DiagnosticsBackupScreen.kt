package com.pourdata.app.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.pourdata.app.data.ConnectionLogEntity
import com.pourdata.app.data.FilterListEntity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DiagnosticsBackupScreen(
    viewModel: PourDataViewModel,
    onExportCa: () -> Unit,
    onOpenSecuritySettings: () -> Unit
) {
    val caCertInstalled by viewModel.caCertInstalled.collectAsState()
    val userCaInstalled by viewModel.userCaInstalled.collectAsState()
    val systemCaInstalled by viewModel.systemCaInstalled.collectAsState()
    val caFingerprint by viewModel.caFingerprint.collectAsState()
    val caExportFeedback by viewModel.caExportFeedback.collectAsState()
    val rootAvailable by viewModel.rootAvailable.collectAsState()
    val rootCheckInProgress by viewModel.rootCheckInProgress.collectAsState()
    val rootInstallInProgress by viewModel.rootInstallInProgress.collectAsState()
    val rootInstallResult by viewModel.rootInstallResult.collectAsState()
    val browserRestartFeedback by viewModel.browserRestartFeedback.collectAsState()

    LaunchedEffect(Unit) {
        viewModel.checkRootAvailability()
    }
    val vpnStatus by viewModel.vpnStatus.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val detectedPrivateDns by viewModel.privateDnsStatus.collectAsState()
    val blocklistDomainCount by viewModel.blocklistDomainCount.collectAsState()
    val filterLists by viewModel.filterLists.collectAsState()
    val recentLogs by viewModel.recentLogs.collectAsState()

    val fontScale = LocalDensity.current.fontScale
    val configuration = LocalConfiguration.current
    val isCompactOrHighScale = fontScale >= 1.3f || configuration.screenWidthDp < 360
    val privateDns = if (vpnStatus.isRunning) vpnStatus.privateDnsStatus else detectedPrivateDns

    var showExportDialog by remember { mutableStateOf(false) }
    var exportedJson by remember { mutableStateOf("") }
    var showImportDialog by remember { mutableStateOf(false) }
    var importJsonInput by remember { mutableStateOf("") }
    var importFeedback by remember { mutableStateOf<String?>(null) }

    val logFilters = listOf("All", "Optimized", "Blocked", "LocalCDN", "Bypassed", "Passthrough", "Cached", "Errors")
    var selectedLogFilter by remember { mutableStateOf("All") }

    val filteredLogs = remember(recentLogs, selectedLogFilter) {
        when (selectedLogFilter) {
            "All" -> recentLogs
            "Optimized" -> recentLogs.filter {
                it.action == "OPTIMIZED" || it.action == "PARAMS_STRIPPED" || it.action == "IMAGE_RECOMPRESSED"
            }
            "Blocked" -> recentLogs.filter { it.action == "BLOCKED" || it.action == "FONT_DROPPED" }
            "LocalCDN" -> recentLogs.filter { it.action == "LOCAL_CDN_HIT" }
            "Bypassed" -> recentLogs.filter { it.action == "BYPASSED" }
            "Passthrough" -> recentLogs.filter { it.action == "PASSTHROUGH" }
            "Cached" -> recentLogs.filter { it.action == "CACHE_HIT" }
            "Errors" -> recentLogs.filter { it.action == "PROXY_ERROR" || it.action == "PASSTHROUGH_ERROR" }
            else -> recentLogs
        }
    }

    val clipboardManager = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // CA Certificate Onboarding & Status Card
        Card(
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(
                containerColor = when {
                    systemCaInstalled -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.6f)
                    userCaInstalled -> MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.6f)
                    else -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.5f)
                }
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = if (systemCaInstalled || userCaInstalled) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                        contentDescription = null,
                        tint = if (systemCaInstalled) {
                            Color(0xFF2E7D32)
                        } else if (userCaInstalled) {
                            Color(0xFFE65100)
                        } else {
                            MaterialTheme.colorScheme.error
                        },
                        modifier = Modifier.size(22.dp)
                    )
                    Text(
                        text = when {
                            systemCaInstalled -> "Root CA: System Trust Active"
                            userCaInstalled -> "Root CA: User Store Only"
                            else -> "Root CA: Not Installed"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }

                Text(
                    text = "System / Zygote CA: ${if (systemCaInstalled) "Installed (trusted by browsers & apps)" else "Not installed"}\n" +
                        "User CA (AndroidCAStore): ${if (userCaInstalled) "Installed (limited to user-CA apps)" else "Not installed"}",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface
                )

                Text(
                    text = "SHA-256: $caFingerprint",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace
                )

                Text(
                    text = "To enable Mode 2 Deep HTTPS Optimization (Android 11+):\n" +
                        "1. Tap 'Save CA Certificate (.crt)' to save pourdata-ca.crt to Downloads/Files.\n" +
                        "2. Tap 'Install Certificate (Settings)' -> Security -> Encryption & credentials -> Install a certificate -> CA certificate -> Install anyway, and pick pourdata-ca.crt.\n" +
                        "3. Return here and tap 'Re-check Status'.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (caExportFeedback != null) {
                    Text(
                        text = caExportFeedback!!,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (caExportFeedback!!.startsWith("Saved")) {
                            Color(0xFF2E7D32)
                        } else {
                            MaterialTheme.colorScheme.error
                        },
                        fontWeight = FontWeight.SemiBold
                    )
                }

                if (isCompactOrHighScale) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onExportCa,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Save CA Certificate (.crt)")
                        }
                        OutlinedButton(
                            onClick = onOpenSecuritySettings,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Install Certificate (Settings)")
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onExportCa,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Save CA Certificate (.crt)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        OutlinedButton(
                            onClick = onOpenSecuritySettings,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Install Certificate (Settings)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }

                OutlinedButton(
                    onClick = { viewModel.refreshCaStatus() },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Re-check Status")
                }

                HorizontalDivider()

                if (isCompactOrHighScale) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { viewModel.installCaWithRoot() },
                            enabled = rootAvailable == true && !rootInstallInProgress && !rootCheckInProgress,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            if (rootInstallInProgress) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Installing...")
                            } else {
                                Text("Install automatically (root)")
                            }
                        }
                        OutlinedButton(
                            onClick = { viewModel.checkRootAvailability(force = true) },
                            enabled = !rootCheckInProgress && !rootInstallInProgress,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (rootCheckInProgress) "Checking..." else "Check root")
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { viewModel.installCaWithRoot() },
                            enabled = rootAvailable == true && !rootInstallInProgress && !rootCheckInProgress,
                            modifier = Modifier.weight(1f)
                        ) {
                            if (rootInstallInProgress) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("Installing...", maxLines = 1, overflow = TextOverflow.Ellipsis)
                            } else {
                                Text("Install automatically (root)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                        OutlinedButton(
                            onClick = { viewModel.checkRootAvailability(force = true) },
                            enabled = !rootCheckInProgress && !rootInstallInProgress
                        ) {
                            Text(if (rootCheckInProgress) "Checking..." else "Check root")
                        }
                    }
                }

                Text(
                    text = when {
                        rootCheckInProgress || rootAvailable == null -> "Checking root access..."
                        rootAvailable == true -> "Installs into the system trust store via tmpfs/bind-mount (Magisk/KernelSU/APatch). Re-apply after reboot."
                        else -> "Requires root access (Magisk, KernelSU, or APatch). Without root, use Save CA Certificate + Install Certificate (Settings) above."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (rootInstallResult != null) {
                    Text(
                        text = rootInstallResult!!.message,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (rootInstallResult!!.success) {
                            Color(0xFF2E7D32)
                        } else {
                            MaterialTheme.colorScheme.error
                        },
                        fontWeight = FontWeight.SemiBold
                    )
                }

                if (rootAvailable == true && caCertInstalled) {
                    OutlinedButton(
                        onClick = { viewModel.restartBrowsers() },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Restart Chrome / Browsers (Root)")
                    }
                    Text(
                        text = "Chrome caches its CA store until restarted. Tap above if Chrome still shows ERR_CERT_AUTHORITY_INVALID.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (browserRestartFeedback != null) {
                        Text(
                            text = browserRestartFeedback!!,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (browserRestartFeedback!!.startsWith("Browsers")) {
                                Color(0xFF2E7D32)
                            } else {
                                MaterialTheme.colorScheme.error
                            },
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }

        // Private DNS Status & Compatibility Card
        PrivateDnsInfoCard(
            status = privateDns,
            settings = settings,
            onBlockDohDotChanged = { block ->
                viewModel.updateSettings { it.copy(blockDohDot = block) }
            }
        )

        // Filterlist Status Card
        Card(
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Filterlist Status",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "$blocklistDomainCount domains",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold
                    )
                }

                filterLists.forEachIndexed { index, list: FilterListEntity ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = list.name,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "${list.lastStatus} • ${list.domainCount} domains",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = list.enabled,
                            onCheckedChange = { enabled ->
                                viewModel.toggleFilterList(list.id, enabled)
                            }
                        )
                    }
                    if (index < filterLists.lastIndex) {
                        HorizontalDivider()
                    }
                }

                Button(
                    onClick = { viewModel.triggerFilterListUpdate() },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Update Filterlists Now")
                }
            }
        }

        // Settings Backup Card
        Card(
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Settings Backup",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Export or import your PourData configuration as JSON.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (isCompactOrHighScale) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                exportedJson = viewModel.exportSettingsJson()
                                showExportDialog = true
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Export JSON")
                        }
                        OutlinedButton(
                            onClick = {
                                importJsonInput = ""
                                importFeedback = null
                                showImportDialog = true
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Import JSON")
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                exportedJson = viewModel.exportSettingsJson()
                                showExportDialog = true
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Export JSON")
                        }
                        OutlinedButton(
                            onClick = {
                                importJsonInput = ""
                                importFeedback = null
                                showImportDialog = true
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Import JSON")
                        }
                    }
                }
            }
        }

        // Live Connection Log
        Card(
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Live Connection Log (${filteredLogs.size})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    TextButton(onClick = { viewModel.clearLogs() }) {
                        Text("Clear")
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    logFilters.forEach { filter ->
                        FilterChip(
                            selected = selectedLogFilter == filter,
                            onClick = { selectedLogFilter = filter },
                            label = { Text(filter) }
                        )
                    }
                }

                if (filteredLogs.isEmpty()) {
                    Text(
                        text = "No connection logs matching '$selectedLogFilter'.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                } else {
                    filteredLogs.take(50).forEachIndexed { index, log ->
                        ConnectionLogRow(log = log)
                        if (index < filteredLogs.take(50).lastIndex) {
                            HorizontalDivider()
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))
    }

    if (showExportDialog) {
        AlertDialog(
            onDismissRequest = { showExportDialog = false },
            title = { Text("Exported Settings JSON") },
            text = {
                OutlinedTextField(
                    value = exportedJson,
                    onValueChange = {},
                    readOnly = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 140.dp, max = 260.dp)
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        clipboardManager.setText(AnnotatedString(exportedJson))
                        showExportDialog = false
                    }
                ) {
                    Text("Copy & Close")
                }
            },
            dismissButton = {
                TextButton(onClick = { showExportDialog = false }) {
                    Text("Close")
                }
            }
        )
    }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text("Import Settings JSON") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = importJsonInput,
                        onValueChange = { importJsonInput = it },
                        placeholder = { Text("Paste exported JSON here...") },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 140.dp, max = 260.dp)
                    )
                    if (importFeedback != null) {
                        Text(
                            text = importFeedback!!,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (importFeedback!!.startsWith("Success")) {
                                Color(0xFF2E7D32)
                            } else {
                                MaterialTheme.colorScheme.error
                            }
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val ok = viewModel.importSettingsJson(importJsonInput)
                        importFeedback = if (ok) {
                            "Success: Settings imported."
                        } else {
                            "Error: Invalid JSON format."
                        }
                    }
                ) {
                    Text("Import")
                }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) {
                    Text("Close")
                }
            }
        )
    }
}

@Composable
private fun ConnectionLogRow(log: ConnectionLogEntity) {
    val timeText = remember(log.timestampMs) {
        SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(log.timestampMs))
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .weight(1f)
                    .padding(end = 8.dp)
            ) {
                val isError = log.action == "PROXY_ERROR" || log.action == "PASSTHROUGH_ERROR"
                Surface(
                    shape = RoundedCornerShape(50),
                    color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondaryContainer
                ) {
                    Text(
                        text = log.action,
                        color = if (isError) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onSecondaryContainer,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Text(
                    text = log.host,
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = timeText,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "${log.appPackage} • ${log.reason}".trim(' ', '•'),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (log.bytesSaved > 0L) {
                Text(
                    text = "+${formatBytes(log.bytesSaved)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}
