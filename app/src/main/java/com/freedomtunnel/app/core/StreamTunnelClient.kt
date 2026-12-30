package com.freedomtunnel.app.core

import com.freedomtunnel.app.model.TunnelConfig
import com.freedomtunnel.app.model.TunnelMode
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

data class TunnelSessionInfo(
    val assignedIp: String,
    val netmask: String,
    val mtu: Int,
    val dns: String
)

class StreamTunnelClient(
    private val config: TunnelConfig,
    private val protectSocket: (Socket) -> Boolean,
    private val onPacketFromServer: (ByteArray) -> Unit,
    private val onDisconnected: (String) -> Unit
) {
    private var rawSocket: Socket? = null
    private var input: InputStream? = null
    private var output: OutputStream? = null
    private var wsStream: WebSocketStream? = null

    private val writeLock = Any()
    private val running = AtomicBoolean(false)
    private var readerThread: Thread? = null
    private var keepaliveThread: Thread? = null

    fun connect(): TunnelSessionInfo {
        val host = config.serverHost.trim()
        if (host.isEmpty()) throw IOException("يرجى إدخال عنوان السيرفر")

        val baseSocket = Socket()
        protectSocket(baseSocket)
        baseSocket.tcpNoDelay = true
        baseSocket.keepAlive = true
        baseSocket.soTimeout = 15000

        TunnelState.log(LogLevel.INFO, "الاتصال بـ $host:${config.serverPort} (${config.mode.displayName})...")
        baseSocket.connect(InetSocketAddress(host, config.serverPort), 12000)

        val finalSocket: Socket = if (config.mode.usesTls) {
            val sni = config.effectiveSni()
            TunnelState.log(LogLevel.INFO, "بدء تفاوض TLS بـ SNI: $sni")
            TlsHelper.wrapWithTls(
                plainSocket = baseSocket,
                sniHost = sni,
                port = config.serverPort,
                allowInsecure = config.allowInsecureTls,
                timeoutMs = 15000
            )
        } else {
            baseSocket
        }

        rawSocket = finalSocket
        val sockIn = finalSocket.getInputStream()
        val sockOut = finalSocket.getOutputStream()
        input = sockIn
        output = sockOut

        when (config.mode) {
            TunnelMode.WS, TunnelMode.WSS -> {
                val ws = WebSocketStream(sockIn, sockOut)
                TunnelState.log(LogLevel.INFO, "ترقية WebSocket على المسار ${config.effectivePath()} Host=${config.effectiveHttpHost()}")
                ws.performClientHandshake(config.effectiveHttpHost(), config.effectivePath())
                wsStream = ws
            }
            TunnelMode.HTTP_TUNNEL -> {
                performHttpUpgrade(sockIn, sockOut)
            }
            TunnelMode.TLS_SNI -> {
                // اتصال مؤطر مباشر فوق TLS
            }
            else -> throw IOException("وضع غير مدعوم في StreamTunnelClient")
        }

        val authJson = JSONObject().apply {
            put("user", config.username)
            put("pass", config.password)
            put("mtu", config.clampedMtu())
            put("ver", 1)
        }.toString().toByteArray(Charsets.UTF_8)

        sendFrame(FrameProtocol.TYPE_AUTH_REQ, authJson)
        val resp = readFrame()
        if (resp.type == FrameProtocol.TYPE_AUTH_ERR) {
            val msg = String(resp.payload, Charsets.UTF_8).ifBlank { "رفض السيرفر بيانات الدخول" }
            throw IOException(msg)
        }
        if (resp.type != FrameProtocol.TYPE_AUTH_OK) {
            throw IOException("رد مصادقة غير متوقع من السيرفر: ${resp.type}")
        }

        val obj = JSONObject(String(resp.payload, Charsets.UTF_8))
        val session = TunnelSessionInfo(
            assignedIp = obj.optString("ip", "10.8.0.2"),
            netmask = obj.optString("netmask", "255.255.255.0"),
            mtu = obj.optInt("mtu", config.clampedMtu()).coerceIn(576, 1500),
            dns = obj.optString("dns", config.dnsPrimary).ifBlank { config.dnsPrimary }
        )

        finalSocket.soTimeout = 0
        running.set(true)
        startLoops()
        return session
    }

    private fun performHttpUpgrade(sockIn: InputStream, sockOut: OutputStream) {
        val rawTemplate = config.customHttpPayload.trim().ifEmpty {
            "GET [path] HTTP/1.1[crlf]Host: [host][crlf]Upgrade: freedom-tunnel[crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf][crlf]"
        }
        var expanded = rawTemplate
            .replace("[host]", config.effectiveHttpHost())
            .replace("[port]", config.serverPort.toString())
            .replace("[sni]", config.effectiveSni())
            .replace("[path]", config.effectivePath())
            .replace("[ua]", "FreedomTunnel/1.0 (Android 13)")
            .replace("[crlf]", "\r\n")
            .replace("[lf]", "\n")
            .replace("[cr]", "\r")

        if (!expanded.endsWith("\r\n\r\n")) {
            expanded += "\r\n\r\n"
        }

        TunnelState.log(LogLevel.INFO, "إرسال HTTP Payload إلى ${config.effectiveHttpHost()}")
        synchronized(writeLock) {
            sockOut.write(expanded.toByteArray(Charsets.ISO_8859_1))
            sockOut.flush()
        }

        val headerText = WebSocketStream.readHttpHeaderBytes(sockIn)
        val statusLine = headerText.substringBefore("\r\n")
        if (!statusLine.contains(" 101 ") && !statusLine.contains(" 200 ")) {
            throw IOException("رد HTTP غير مقبول من السيرفر: $statusLine")
        }
        TunnelState.log(LogLevel.OK, "رد السيرفر: $statusLine")
    }

    private fun sendFrame(type: Int, payload: ByteArray) {
        val ws = wsStream
        if (ws != null) {
            val encoded = FrameProtocol.encodeFrameBytes(type, payload)
            ws.sendBinary(encoded)
        } else {
            val out = output ?: throw IOException("القناة غير مفتوحة")
            synchronized(writeLock) {
                FrameProtocol.writeFrame(out, type, payload)
            }
        }
    }

    private fun readFrame(): TunnelFrame {
        val ws = wsStream
        return if (ws != null) {
            val msg = ws.readBinaryMessage()
            FrameProtocol.decodeFrameBytes(msg)
        } else {
            val inp = input ?: throw IOException("القناة غير مفتوحة")
            FrameProtocol.readFrame(inp)
        }
    }

    fun sendPacket(ipPacket: ByteArray) {
        if (!running.get()) return
        sendFrame(FrameProtocol.TYPE_IP_PACKET, ipPacket)
        TunnelState.addTx(ipPacket.size)
    }

    private fun startLoops() {
        readerThread = Thread({
            try {
                while (running.get()) {
                    val frame = readFrame()
                    when (frame.type) {
                        FrameProtocol.TYPE_IP_PACKET -> {
                            TunnelState.addRx(frame.payload.size)
                            onPacketFromServer(frame.payload)
                        }
                        FrameProtocol.TYPE_PING -> {
                            sendFrame(FrameProtocol.TYPE_PONG, frame.payload)
                        }
                        FrameProtocol.TYPE_PONG -> {
                            if (frame.payload.size == 8) {
                                val sent = ByteBuffer.wrap(frame.payload).long
                                val rtt = (System.currentTimeMillis() - sent).coerceAtLeast(0L)
                                TunnelState.setLatency(rtt)
                            }
                        }
                        FrameProtocol.TYPE_CLOSE -> {
                            throw IOException("أغلق السيرفر النفق")
                        }
                    }
                }
            } catch (e: Exception) {
                if (running.getAndSet(false)) {
                    onDisconnected(e.message ?: "انقطع الاتصال بالنفق")
                }
            }
        }, "FT-StreamReader").apply { isDaemon = true; start() }

        keepaliveThread = Thread({
            while (running.get()) {
                try {
                    Thread.sleep(10_000L)
                    if (!running.get()) break
                    val ts = ByteBuffer.allocate(8).putLong(System.currentTimeMillis()).array()
                    sendFrame(FrameProtocol.TYPE_PING, ts)
                } catch (_: Exception) {
                    break
                }
            }
        }, "FT-StreamKeepalive").apply { isDaemon = true; start() }
    }

    fun close() {
        val wasRunning = running.getAndSet(false)
        if (wasRunning) {
            try {
                sendFrame(FrameProtocol.TYPE_CLOSE, ByteArray(0))
            } catch (_: Exception) {
            }
        }
        try {
            wsStream?.sendClose()
        } catch (_: Exception) {
        }
        try {
            rawSocket?.close()
        } catch (_: Exception) {
        }
        readerThread?.interrupt()
        keepaliveThread?.interrupt()
        rawSocket = null
        input = null
        output = null
        wsStream = null
    }
}
