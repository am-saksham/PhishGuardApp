package com.phishguard.android.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class ShieldStats(
    val vpnActive: Boolean = false,
    val queriesInspected: Long = 0L,
    val threatsBlocked: Long = 0L,
    val lastBlockedDomain: String? = null,
    val listVersion: Long = 0L,
    val lastStatusNote: String = "Idle",
)

object VpnStateStore {
    private val _state = MutableStateFlow(ShieldStats())
    val state: StateFlow<ShieldStats> = _state.asStateFlow()

    fun setVpnActive(
        active: Boolean,
        note: String,
    ) {
        _state.update { it.copy(vpnActive = active, lastStatusNote = note) }
    }

    fun recordInspected() {
        _state.update { it.copy(queriesInspected = it.queriesInspected + 1L) }
    }

    fun recordBlocked(domain: String) {
        _state.update {
            it.copy(
                queriesInspected = it.queriesInspected + 1L,
                threatsBlocked = it.threatsBlocked + 1L,
                lastBlockedDomain = domain,
                lastStatusNote = "Blocked $domain",
            )
        }
    }

    fun updateListVersion(version: Long) {
        _state.update { it.copy(listVersion = version) }
    }
}
