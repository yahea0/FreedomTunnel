package com.freedomtunnel.app.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

enum class ConnectionStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING
}

enum class LogLevel(val tag: String) {
    INFO("INFO"),
    OK("OK  "),
    WARN("WARN"),
    ERR("ERR ")
}

data class TunnelSnapshot(
    val status: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val detail: String = "جاهز للاتصال",
    val assignedIp: String = "--",
    val connectedSinceMs: Long = 0L,
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val rxSpeedBps: Long = 0L,
    val txSpeedBps: Long = 0L,
    val latencyMs: Long = -1L
)

object TunnelState {
    private const val MAX_LOGS = 300

    private val _snapshot = MutableStateFlow(TunnelSnapshot())
    val snapshot: StateFlow<TunnelSnapshot> = _snapshot.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val logLock = Any()
    private val logBuffer = ArrayDeque<String>(MAX_LOGS + 1)
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

    private val rxCounter = AtomicLong(0L)
    private val txCounter = AtomicLong(0L)
    private var prevRx = 0L
    private var prevTx = 0L
    private var lastTickMs = 0L

    fun log(level: LogLevel, message: String) {
        val ts = synchronized(timeFormat) { timeFormat.format(Date()) }
        val line = "[$ts] [${level.tag}] $message"
        val copy = synchronized(logLock) {
            if (logBuffer.size >= MAX_LOGS) {
                logBuffer.removeFirst()
            }
            logBuffer.addLast(line)
            logBuffer.toList()
        }
        _logs.value = copy
    }

    fun clearLogs() {
        synchronized(logLock) {
            logBuffer.clear()
        }
        _logs.value = emptyList()
    }

    fun setStatus(
        status: ConnectionStatus,
        detail: String,
        assignedIp: String? = null
    ) {
        val current = _snapshot.value
        val since = when {
            status == ConnectionStatus.CONNECTED && current.connectedSinceMs == 0L ->
                System.currentTimeMillis()
            status == ConnectionStatus.DISCONNECTED -> 0L
            else -> current.connectedSinceMs
        }
        _snapshot.value = current.copy(
            status = status,
            detail = detail,
            assignedIp = assignedIp ?: if (status == ConnectionStatus.DISCONNECTED) "--" else current.assignedIp,
            connectedSinceMs = since,
            rxSpeedBps = if (status == ConnectionStatus.DISCONNECTED) 0L else current.rxSpeedBps,
            txSpeedBps = if (status == ConnectionStatus.DISCONNECTED) 0L else current.txSpeedBps
        )
    }

    fun resetCounters() {
        rxCounter.set(0L)
        txCounter.set(0L)
        prevRx = 0L
        prevTx = 0L
        lastTickMs = System.currentTimeMillis()
        _snapshot.value = _snapshot.value.copy(
            rxBytes = 0L,
            txBytes = 0L,
            rxSpeedBps = 0L,
            txSpeedBps = 0L,
            latencyMs = -1L
        )
    }

    fun addRx(bytes: Int) {
        if (bytes > 0) rxCounter.addAndGet(bytes.toLong())
    }

    fun addTx(bytes: Int) {
        if (bytes > 0) txCounter.addAndGet(bytes.toLong())
    }

    fun setLatency(ms: Long) {
        _snapshot.value = _snapshot.value.copy(latencyMs = ms)
    }

    fun sampleSpeed() {
        val now = System.currentTimeMillis()
        val rx = rxCounter.get()
        val tx = txCounter.get()
        val dt = (now - lastTickMs).coerceAtLeast(250L)
        val rxRate = ((rx - prevRx).coerceAtLeast(0L) * 1000L) / dt
        val txRate = ((tx - prevTx).coerceAtLeast(0L) * 1000L) / dt
        prevRx = rx
        prevTx = tx
        lastTickMs = now
        _snapshot.value = _snapshot.value.copy(
            rxBytes = rx,
            txBytes = tx,
            rxSpeedBps = rxRate,
            txSpeedBps = txRate
        )
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
        val gb = mb / 1024.0
        return String.format(Locale.US, "%.2f GB", gb)
    }

    fun formatDuration(connectedSinceMs: Long): String {
        if (connectedSinceMs <= 0L) return "00:00:00"
        val totalSec = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
        val h = totalSec / 3600L
        val m = (totalSec % 3600L) / 60L
        val s = totalSec % 60L
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    }
}
