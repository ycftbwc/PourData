package com.pourdata.app.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class VpnMode {
    DNS_ONLY,
    DEEP_OPTIMIZATION
}

data class VpnStatus(
    val isRunning: Boolean = false,
    val isPaused: Boolean = false,
    val mode: VpnMode = VpnMode.DNS_ONLY,
    val activeSessions: Int = 0,
    val proxyPort: Int = 0,
    val privateDnsStatus: PrivateDnsStatus = PrivateDnsStatus()
)

object VpnStateHolder {
    private val _status = MutableStateFlow(VpnStatus())
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    fun update(transform: (VpnStatus) -> VpnStatus) {
        _status.update(transform)
    }
}
