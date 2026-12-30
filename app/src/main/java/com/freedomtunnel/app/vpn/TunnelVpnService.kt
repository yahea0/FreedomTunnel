package com.freedomtunnel.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.freedomtunnel.app.MainActivity
import com.freedomtunnel.app.R
import com.freedomtunnel.app.core.ConnectionStatus
import com.freedomtunnel.app.core.DnsTunnelClient
import com.freedomtunnel.app.core.LogLevel
import com.freedomtunnel.app.core.Socks5Bridge
import com.freedomtunnel.app.core.StreamTunnelClient
import com.freedomtunnel.app.core.TunnelSessionInfo
import com.freedomtunnel.app.core.TunnelState
import com.freedomtunnel.app.core.UdpTunnelClient
import com.freedomtunnel.app.model.TunnelConfig
import com.freedomtunnel.app.model.TunnelMode
import com.freedomtunnel.app.storage.ConfigStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean

class TunnelVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var mainJob: Job? = null
    private var tickerJob: Job? = null

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunOut: FileOutputStream? = null
    private val tunWriteLock = Any()

    private var streamClient: StreamTunnelClient? = null
    private var udpClient: UdpTunnelClient? = null
    private var dnsClient: DnsTunnelClient? = null
    private var socksBridge: Socks5Bridge? = null

    private val stoppingByUser = AtomicBoolean(false)
    private lateinit var notifManager: NotificationManager

    override fun onCreate() {
        super.onCreate()
        notifManager = getSystemService(NotificationManager::class.java)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stoppingByUser.set(true)
                TunnelState.log(LogLevel.INFO, "إيقاف الاتصال بطلب من المستخدم...")
                stopAllAndFinish()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                stoppingByUser.set(false)
                val config = ConfigStore(this).getActiveConfig()
                startForeground(NOTIF_ID, buildNotification("جارٍ إنشاء الاتصال...", config.mode.displayName))
                mainJob?.cancel()
                mainJob = serviceScope.launch {
                    runConnectionLoop(config)
                }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun runConnectionLoop(config: TunnelConfig) {
        TunnelState.resetCounters()
        startTicker(config)

        var attempt = 0
        while (serviceScope.isActive && !stoppingByUser.get()) {
            attempt++
            val status = if (attempt == 1) ConnectionStatus.CONNECTING else ConnectionStatus.RECONNECTING
            TunnelState.setStatus(status, "الاتصال بـ ${config.serverHost}:${config.serverPort} (${config.mode.displayName})")
            updateNotification("جارٍ الاتصال...", "${config.mode.displayName} • ${config.serverHost}")

            val disconnectSignal = java.util.concurrent.CompletableDeferred<String>()
            try {
                if (config.mode == TunnelMode.SOCKS5_PROXY) {
                    val bridge = Socks5Bridge(config, ::protect)
                    socksBridge = bridge
                    bridge.start()
                    establishSocksHintVpn(config)
                    TunnelState.setStatus(
                        ConnectionStatus.CONNECTED,
                        "جسر محلي: SOCKS5 :${config.localSocksPort} | HTTP :${config.localHttpPort}",
                        "127.0.0.1:${config.localSocksPort}"
                    )
                    updateNotification(
                        "متصل (SOCKS5 Proxy)",
                        "HTTP 127.0.0.1:${config.localHttpPort} • SOCKS5 :${config.localSocksPort}"
                    )
                    // انتظار أمر الإيقاف من المستخدم
                    while (serviceScope.isActive && !stoppingByUser.get()) {
                        delay(1000L)
                    }
                    break
                } else {
                    val session: TunnelSessionInfo = when (config.mode) {
                        TunnelMode.UDP_TUNNEL -> {
                            val c = UdpTunnelClient(
                                config = config,
                                protectSocket = ::protect,
                                onPacketFromServer = ::writePacketToTun,
                                onDisconnected = { reason -> disconnectSignal.complete(reason) }
                            )
                            udpClient = c
                            c.connect()
                        }
                        TunnelMode.DNS_TUNNEL -> {
                            val c = DnsTunnelClient(
                                config = config,
                                protectSocket = ::protect,
                                onPacketFromServer = ::writePacketToTun,
                                onDisconnected = { reason -> disconnectSignal.complete(reason) }
                            )
                            dnsClient = c
                            c.connect()
                        }
                        else -> {
                            val c = StreamTunnelClient(
                                config = config,
                                protectSocket = ::protect,
                                onPacketFromServer = ::writePacketToTun,
                                onDisconnected = { reason -> disconnectSignal.complete(reason) }
                            )
                            streamClient = c
                            c.connect()
                        }
                    }

                    attempt = 0
                    TunnelState.log(
                        LogLevel.OK,
                        "تمت المصادقة! IP=${session.assignedIp} MTU=${session.mtu} DNS=${session.dns}"
                    )
                    establishFullTun(config, session)
                    TunnelState.setStatus(
                        ConnectionStatus.CONNECTED,
                        "النفق نشط عبر ${config.mode.displayName}",
                        session.assignedIp
                    )

                    val readJob = serviceScope.launch(Dispatchers.IO) {
                        readTunLoop(config.mode)
                    }

                    val dropReason = disconnectSignal.await()
                    readJob.cancel()
                    if (!stoppingByUser.get()) {
                        TunnelState.log(LogLevel.WARN, "انقطع الاتصال: $dropReason")
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                TunnelState.log(LogLevel.ERR, e.message ?: "فشل الاتصال بالسيرفر")
                TunnelState.setStatus(ConnectionStatus.DISCONNECTED, e.message ?: "فشل الاتصال")
            } finally {
                cleanupTransportOnly()
            }

            if (stoppingByUser.get() || !config.autoReconnect) {
                break
            }

            val backoffSec = when {
                attempt <= 1 -> 2L
                attempt == 2 -> 4L
                attempt == 3 -> 8L
                else -> 15L
            }
            TunnelState.log(LogLevel.INFO, "إعادة المحاولة خلال $backoffSec ثوانٍ...")
            TunnelState.setStatus(ConnectionStatus.RECONNECTING, "إعادة المحاولة خلال $backoffSec ثوانٍ...")
            delay(backoffSec * 1000L)
        }

        stopAllAndFinish()
    }

    private fun establishFullTun(config: TunnelConfig, session: TunnelSessionInfo) {
        val builder = Builder()
            .setSession("FreedomTunnel - ${config.mode.displayName}")
            .setMtu(session.mtu)
            .addAddress(session.assignedIp, 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(config.dnsPrimary.ifBlank { session.dns })

        if (config.dnsSecondary.isNotBlank()) {
            try { builder.addDnsServer(config.dnsSecondary.trim()) } catch (_: Exception) {}
        }

        if (config.bypassLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            try {
                builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("10.0.0.0"), 8))
                builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("172.16.0.0"), 12))
                builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("192.168.0.0"), 16))
            } catch (_: Exception) {}
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {}

        val pfd = builder.establish()
            ?: throw IllegalStateException("فشل إنشاء واجهة VPN على النظام")
        vpnInterface = pfd
        tunOut = FileOutputStream(pfd.fileDescriptor)
    }

    private fun establishSocksHintVpn(config: TunnelConfig) {
        // ملاحظة: في وضع SOCKS5 لا نلتقط 0.0.0.0/0 حتى لا ينقطع الترافيك غير الداعم للبروكسي،
        // بل نربط HttpProxy لمن يدعمه ونشغل المنافذ المحلية 127.0.0.1:localSocksPort / localHttpPort.
        val builder = Builder()
            .setSession("FreedomTunnel SOCKS5 Proxy")
            .setMtu(1500)
            .addAddress("10.250.0.2", 30)
            .setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", config.localHttpPort))

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {}

        vpnInterface = builder.establish()
        TunnelState.log(
            LogLevel.WARN,
            "وضع SOCKS5 يوجّه المتصفحات والتطبيقات الداعمة للبروكسي فقط (لتوجيه كامل النظام استخدم TLS/WSS/WS/HTTP/UDP/DNS)."
        )
    }

    private fun readTunLoop(mode: TunnelMode) {
        val pfd = vpnInterface ?: return
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32768)

        while (serviceScope.isActive && !stoppingByUser.get()) {
            val len = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (len < 0) break
            if (len < 20) continue
            val ipVersion = (buffer[0].toInt() ushr 4) and 0x0F
            if (ipVersion != 4) continue // نفق IPv4 حالياً

            val packet = buffer.copyOf(len)
            when (mode) {
                TunnelMode.UDP_TUNNEL -> udpClient?.sendPacket(packet)
                TunnelMode.DNS_TUNNEL -> dnsClient?.sendPacket(packet)
                else -> streamClient?.sendPacket(packet)
            }
        }
    }

    private fun writePacketToTun(packet: ByteArray) {
        val out = tunOut ?: return
        if (packet.size < 20) return
        synchronized(tunWriteLock) {
            try {
                out.write(packet)
            } catch (_: Exception) {
            }
        }
    }

    private fun startTicker(config: TunnelConfig) {
        tickerJob?.cancel()
        tickerJob = serviceScope.launch {
            while (isActive && !stoppingByUser.get()) {
                delay(1000L)
                TunnelState.sampleSpeed()
                val snap = TunnelState.snapshot.value
                if (snap.status == ConnectionStatus.CONNECTED) {
                    val rx = TunnelState.formatBytes(snap.rxSpeedBps) + "/s"
                    val tx = TunnelState.formatBytes(snap.txSpeedBps) + "/s"
                    val dur = TunnelState.formatDuration(snap.connectedSinceMs)
                    updateNotification(
                        "متصل • $dur (${config.mode.displayName})",
                        "↓ $rx   ↑ $tx"
                    )
                }
            }
        }
    }

    private fun cleanupTransportOnly() {
        try { streamClient?.close() } catch (_: Exception) {}
        try { udpClient?.close() } catch (_: Exception) {}
        try { dnsClient?.close() } catch (_: Exception) {}
        try { socksBridge?.close() } catch (_: Exception) {}
        streamClient = null
        udpClient = null
        dnsClient = null
        socksBridge = null

        synchronized(tunWriteLock) {
            try { tunOut?.close() } catch (_: Exception) {}
            tunOut = null
        }
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
    }

    private fun stopAllAndFinish() {
        tickerJob?.cancel()
        cleanupTransportOnly()
        TunnelState.setStatus(ConnectionStatus.DISCONNECTED, "تم إيقاف الاتصال")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stoppingByUser.set(true)
        TunnelState.log(LogLevel.WARN, "سحب النظام صلاحية VPN")
        stopAllAndFinish()
        super.onRevoke()
    }

    override fun onDestroy() {
        stoppingByUser.set(true)
        cleanupTransportOnly()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notif_channel_desc)
                setShowBadge(false)
            }
            notifManager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, TunnelVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, "إيقاف", stopIntent)
            .build()
    }

    private fun updateNotification(title: String, text: String) {
        try {
            notifManager.notify(NOTIF_ID, buildNotification(title, text))
        } catch (_: Exception) {
        }
    }

    companion object {
        const val ACTION_START = "com.freedomtunnel.app.START"
        const val ACTION_STOP = "com.freedomtunnel.app.STOP"
        private const val CHANNEL_ID = "freedom_tunnel_channel"
        private const val NOTIF_ID = 1001
    }
}
