package com.freedomtunnel.app.core

import com.freedomtunnel.app.model.TunnelConfig
import org.json.JSONObject
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

class UdpTunnelClient(
    private val config: TunnelConfig,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val onPacketFromServer: (ByteArray) -> Unit,
    private val onDisconnected: (String) -> Unit
) {
    private var socket: DatagramSocket? = null
    private var serverAddress: InetAddress? = null
    private var sessionId: Int = 0
    private val running = AtomicBoolean(false)
    private var lastRxTimeMs = 0L
    private var readerThread: Thread? = null
    private var keepaliveThread: Thread? = null

    fun connect(): TunnelSessionInfo {
        val host = config.serverHost.trim()
        if (host.isEmpty()) throw IOException("يرجى إدخال عنوان السيرفر")

        val addr = InetAddress.getByName(host)
        serverAddress = addr

        val ds = DatagramSocket()
        protectSocket(ds)
        ds.connect(InetSocketAddress(addr, config.serverPort))
        ds.soTimeout = 2000
        socket = ds

        val authPayload = JSONObject().apply {
            put("user", config.username)
            put("pass", config.password)
            put("mtu", config.clampedMtu())
            put("ver", 1)
        }.toString().toByteArray(Charsets.UTF_8)

        TunnelState.log(LogLevel.INFO, "إرسال مصادقة UDP إلى $host:${config.serverPort}...")
        var authResp: ByteArray? = null
        val recvBuf = ByteArray(4096)

        for (attempt in 1..4) {
            sendRaw(0, FrameProtocol.TYPE_AUTH_REQ, authPayload)
            try {
                val dp = DatagramPacket(recvBuf, recvBuf.size)
                ds.receive(dp)
                if (dp.length >= 5) {
                    authResp = recvBuf.copyOf(dp.length)
                    break
                }
            } catch (_: SocketTimeoutException) {
                TunnelState.log(LogLevel.WARN, "إعادة محاولة مصادقة UDP ($attempt/4)")
            }
        }

        val resp = authResp ?: throw IOException("لا يوجد رد من سيرفر UDP")
        val bb = ByteBuffer.wrap(resp)
        val sid = bb.int
        val ftype = bb.get().toInt() and 0xFF
        val body = ByteArray(resp.size - 5)
        bb.get(body)

        if (ftype == FrameProtocol.TYPE_AUTH_ERR) {
            throw IOException(String(body, Charsets.UTF_8).ifBlank { "رفض السيرفر بيانات الدخول" })
        }
        if (ftype != FrameProtocol.TYPE_AUTH_OK || sid == 0) {
            throw IOException("رد UDP غير متوقع: $ftype")
        }

        sessionId = sid
        val obj = JSONObject(String(body, Charsets.UTF_8))
        val session = TunnelSessionInfo(
            assignedIp = obj.optString("ip", "10.8.0.2"),
            netmask = obj.optString("netmask", "255.255.255.0"),
            mtu = obj.optInt("mtu", config.clampedMtu()).coerceIn(576, 1280),
            dns = obj.optString("dns", config.dnsPrimary).ifBlank { config.dnsPrimary }
        )

        ds.soTimeout = 3000
        lastRxTimeMs = System.currentTimeMillis()
        running.set(true)
        startLoops()
        return session
    }

    private fun sendRaw(sid: Int, type: Int, payload: ByteArray) {
        val ds = socket ?: return
        val buf = ByteBuffer.allocate(5 + payload.size)
        buf.putInt(sid)
        buf.put((type and 0xFF).toByte())
        buf.put(payload)
        val arr = buf.array()
        ds.send(DatagramPacket(arr, arr.size))
    }

    fun sendPacket(ipPacket: ByteArray) {
        if (!running.get()) return
        try {
            sendRaw(sessionId, FrameProtocol.TYPE_IP_PACKET, ipPacket)
            TunnelState.addTx(ipPacket.size)
        } catch (_: Exception) {
        }
    }

    private fun startLoops() {
        readerThread = Thread({
            val buf = ByteArray(4096)
            val ds = socket ?: return@Thread
            try {
                while (running.get()) {
                    try {
                        val dp = DatagramPacket(buf, buf.size)
                        ds.receive(dp)
                        if (dp.length < 5) continue
                        lastRxTimeMs = System.currentTimeMillis()
                        val bb = ByteBuffer.wrap(buf, 0, dp.length)
                        val sid = bb.int
                        if (sid != sessionId) continue
                        val ftype = bb.get().toInt() and 0xFF
                        val payload = ByteArray(dp.length - 5)
                        bb.get(payload)
                        when (ftype) {
                            FrameProtocol.TYPE_IP_PACKET -> {
                                TunnelState.addRx(payload.size)
                                onPacketFromServer(payload)
                            }
                            FrameProtocol.TYPE_PING -> {
                                sendRaw(sessionId, FrameProtocol.TYPE_PONG, payload)
                            }
                            FrameProtocol.TYPE_PONG -> {
                                if (payload.size == 8) {
                                    val sent = ByteBuffer.wrap(payload).long
                                    TunnelState.setLatency((System.currentTimeMillis() - sent).coerceAtLeast(0L))
                                }
                            }
                            FrameProtocol.TYPE_CLOSE -> {
                                throw IOException("أغلق سيرفر UDP الجلسة")
                            }
                        }
                    } catch (_: SocketTimeoutException) {
                        if (System.currentTimeMillis() - lastRxTimeMs > 45_000L) {
                            throw IOException("انتهت مهلة اتصال UDP")
                        }
                    }
                }
            } catch (e: Exception) {
                if (running.getAndSet(false)) {
                    onDisconnected(e.message ?: "انقطع نفق UDP")
                }
            }
        }, "FT-UdpReader").apply { isDaemon = true; start() }

        keepaliveThread = Thread({
            while (running.get()) {
                try {
                    Thread.sleep(8_000L)
                    if (!running.get()) break
                    val ts = ByteBuffer.allocate(8).putLong(System.currentTimeMillis()).array()
                    sendRaw(sessionId, FrameProtocol.TYPE_PING, ts)
                } catch (_: Exception) {
                    break
                }
            }
        }, "FT-UdpKeepalive").apply { isDaemon = true; start() }
    }

    fun close() {
        val wasRunning = running.getAndSet(false)
        if (wasRunning && sessionId != 0) {
            try {
                sendRaw(sessionId, FrameProtocol.TYPE_CLOSE, ByteArray(0))
            } catch (_: Exception) {
            }
        }
        try {
            socket?.close()
        } catch (_: Exception) {
        }
        readerThread?.interrupt()
        keepaliveThread?.interrupt()
        socket = null
    }
}
