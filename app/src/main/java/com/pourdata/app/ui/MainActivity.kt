package com.pourdata.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextOverflow
import androidx.core.content.ContextCompat
import com.pourdata.app.vpn.PourDataVpnService
import com.pourdata.app.vpn.VpnNotificationManager
import com.pourdata.app.vpn.VpnStateHolder

class MainActivity : ComponentActivity() {

    private val viewModel: PourDataViewModel by viewModels()

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Proceed regardless; foreground service still runs
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            PourDataTheme {
                var selectedTab by rememberSaveable { mutableIntStateOf(0) }
                val createCaCertLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
                ) { uri ->
                    if (uri != null) {
                        viewModel.exportCaCertToUri(uri)
                    }
                }
                val fontScale = LocalDensity.current.fontScale
                val screenWidthDp = LocalConfiguration.current.screenWidthDp
                val useCompactNavLabel = fontScale > 1.3f || screenWidthDp < 360

                Scaffold(
                    bottomBar = {
                        NavigationBar {
                            NavigationBarItem(
                                selected = selectedTab == 0,
                                onClick = { selectedTab = 0 },
                                icon = { Icon(Icons.Filled.Dashboard, contentDescription = "Dashboard") },
                                label = {
                                    Text(
                                        text = "Dashboard",
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = if (useCompactNavLabel) MaterialTheme.typography.labelSmall else MaterialTheme.typography.labelMedium
                                    )
                                }
                            )
                            NavigationBarItem(
                                selected = selectedTab == 1,
                                onClick = { selectedTab = 1 },
                                icon = { Icon(Icons.Filled.Tune, contentDescription = "Modules") },
                                label = {
                                    Text(
                                        text = "Modules",
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = if (useCompactNavLabel) MaterialTheme.typography.labelSmall else MaterialTheme.typography.labelMedium
                                    )
                                }
                            )
                            NavigationBarItem(
                                selected = selectedTab == 2,
                                onClick = { selectedTab = 2 },
                                icon = { Icon(Icons.Filled.Apps, contentDescription = "Apps") },
                                label = {
                                    Text(
                                        text = "Apps",
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = if (useCompactNavLabel) MaterialTheme.typography.labelSmall else MaterialTheme.typography.labelMedium
                                    )
                                }
                            )
                            NavigationBarItem(
                                selected = selectedTab == 3,
                                onClick = { selectedTab = 3 },
                                icon = { Icon(Icons.Filled.BugReport, contentDescription = "Diagnostics") },
                                label = {
                                    Text(
                                        text = "Diagnostics",
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = if (useCompactNavLabel) MaterialTheme.typography.labelSmall else MaterialTheme.typography.labelMedium
                                    )
                                }
                            )
                        }
                    }
                ) { innerPadding ->
                    Box(modifier = Modifier.padding(innerPadding)) {
                        when (selectedTab) {
                            0 -> DashboardScreen(
                                viewModel = viewModel,
                                onToggleVpn = { toggleVpn() }
                            )
                            1 -> ModulesScreen(viewModel = viewModel)
                            2 -> AppsExceptionsScreen(viewModel = viewModel)
                            3 -> DiagnosticsBackupScreen(
                                viewModel = viewModel,
                                onExportCa = { createCaCertLauncher.launch("pourdata-ca.crt") },
                                onOpenSecuritySettings = { openSecuritySettings() }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun toggleVpn() {
        if (VpnStateHolder.status.value.isRunning) {
            val stopIntent = Intent(this, PourDataVpnService::class.java).apply {
                action = VpnNotificationManager.ACTION_STOP
            }
            startService(stopIntent)
        } else {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent == null) {
                startVpnService()
            } else {
                vpnConsentLauncher.launch(prepareIntent)
            }
        }
    }

    private fun startVpnService() {
        val startIntent = Intent(this, PourDataVpnService::class.java).apply {
            action = VpnNotificationManager.ACTION_START
        }
        ContextCompat.startForegroundService(this, startIntent)
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshPrivateDnsStatus()
        viewModel.refreshCaStatus()
    }

    private fun openSecuritySettings() {
        try {
            startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
        } catch (_: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            } catch (_: Exception) {
            }
        }
    }
}
