package com.freedomtunnel.app.core

import com.freedomtunnel.app.model.TunnelConfig
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class Socks5Bridge(
    private val config: TunnelConfig,
    private val protectSocket: (Socket) -> Boolean
) {
    private val running = AtomicBoolean(false)
    private val executor = Executors.newCachedThreadPool()
    private var localSocksServer: ServerSocket? = null
    private var localHttpServer: ServerSocket? = null

    fun start() {
        val host = config.serverHost.trim()
        if (host.isEmpty()) throw IOException("يرجى إدخال عنوان سيرفر SOCKS5")

        // اختبار مصادقة السيرفر البعيد قبل فتح المنافذ المحلية
        val startMs = System.currentTimeMillis()
        val testSock = openRemoteSocks5Socket()
        testSock.close()
        TunnelState.setLatency((System.currentTimeMillis() - startMs).coerceAtLeast(0L))

        val socksPort = config.localSocksPort.coerceIn(1024, 65535)
        val httpPort = config.localHttpPort.coerceIn(1024, 65535)

        val socksSrv = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress("127.0.0.1", socksPort))
        }
        val httpSrv = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress("127.0.0.1", httpPort))
        }

        localSocksServer = socksSrv
        localHttpServer = httpSrv
        running.set(true)

        executor.execute { acceptLoop(socksSrv, isHttp = false) }
        executor.execute { acceptLoop(httpSrv, isHttp = true) }

        TunnelState.log(LogLevel.OK, "جسر محلي SOCKS5 يعمل على 127.0.0.1:$socksPort")
        TunnelState.log(LogLevel.OK, "جسر محلي HTTP/HTTPS يعمل على 127.0.0.1:$httpPort")
    }

    private fun acceptLoop(server: ServerSocket, isHttp: Boolean) {
        while (running.get()) {
            val client = try {
                server.accept()
            } catch (_: Exception) {
                break
            }
            executor.execute {
                try {
                    client.tcpNoDelay = true
                    if (isHttp) handleHttpProxyClient(client) else handleSocks5Client(client)
                } catch (_: Exception) {
                } finally {
                    try { client.close() } catch (_: Exception) {}
                }
            }
        }
    }

    private fun handleSocks5Client(client: Socket) {
        val cIn = client.getInputStream()
        val cOut = client.getOutputStream()

        val ver = cIn.read()
        val nMethods = cIn.read()
        if (ver != 5 || nMethods < 0) return
        val methods = ByteArray(nMethods)
        FrameProtocol.readFully(cIn, methods)
        cOut.write(byteArrayOf(0x05, 0x00)) // بدون مصادقة محلياً على localhost
        cOut.flush()

        val reqHdr = ByteArray(4)
        FrameProtocol.readFully(cIn, reqHdr)
        if ((reqHdr[0].toInt() and 0xFF) != 5 || (reqHdr[1].toInt() and 0xFF) != 1) {
            cOut.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            cOut.flush()
            return
        }

        val (dstHost, dstPort) = readSocksAddress(cIn, reqHdr[3].toInt() and 0xFF)
        val remote = connectViaRemoteSocks5(dstHost, dstPort)
        remote.use {
            cOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            cOut.flush()
            relayBidirectional(client, it)
        }
    }

    private fun handleHttpProxyClient(client: Socket) {
        val cIn = client.getInputStream()
        val cOut = client.getOutputStream()
        val header = WebSocketStream.readHttpHeaderBytes(cIn)
        val lines = header.split("\r\n")
        val requestLine = lines.firstOrNull() ?: return
        val parts = requestLine.split(" ")
        if (parts.size < 3) return
        val method = parts[0].uppercase()
        val target = parts[1]

        if (method == "CONNECT") {
            val hostPort = target.split(":")
            val dstHost = hostPort[0]
            val dstPort = hostPort.getOrNull(1)?.toIntOrNull() ?: 443
            val remote = connectViaRemoteSocks5(dstHost, dstPort)
            remote.use {
                cOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                cOut.flush()
                relayBidirectional(client, it)
            }
        } else {
            val hostHeader = lines.firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                ?.substringAfter(":")?.trim().orEmpty()
            val stripped = when {
                target.startsWith("http://", ignoreCase = true) -> {
                    val afterScheme = target.substring(7)
                    val pathIdx = afterScheme.indexOf('/')
                    val hp = if (pathIdx >= 0) afterScheme.substring(0, pathIdx) else afterScheme
                    Pair(hp, if (pathIdx >= 0) afterScheme.substring(pathIdx) else "/")
                }
                else -> Pair(hostHeader, target)
            }
            val hpParts = stripped.first.split(":")
            val dstHost = hpParts[0].ifBlank { return }
            val dstPort = hpParts.getOrNull(1)?.toIntOrNull() ?: 80

            val remote = connectViaRemoteSocks5(dstHost, dstPort)
            remote.use {
                val rebuilt = buildString {
                    append(method).append(' ').append(stripped.second).append(' ').append(parts[2]).append("\r\n")
                    for (i in 1 until lines.size) {
                        val ln = lines[i]
                        if (ln.isEmpty()) break
                        if (!ln.startsWith("Proxy-Connection:", ignoreCase = true)) {
                            append(ln).append("\r\n")
                        }
                    }
                    append("Connection: close\r\n\r\n")
                }
                val rOut = it.getOutputStream()
                rOut.write(rebuilt.toByteArray(Charsets.ISO_8859_1))
                rOut.flush()
                TunnelState.addTx(rebuilt.length)
                relayBidirectional(client, it)
            }
        }
    }

    private fun openRemoteSocks5Socket(): Socket {
        val sock = Socket()
        protectSocket(sock)
        sock.tcpNoDelay = true
        sock.soTimeout = 10_000
        sock.connect(InetSocketAddress(config.serverHost.trim(), config.serverPort), 10_000)

        val rIn = sock.getInputStream()
        val rOut = sock.getOutputStream()
        val hasAuth = config.username.isNotEmpty() || config.password.isNotEmpty()

        if (hasAuth) {
            rOut.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            rOut.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        rOut.flush()

        val choice = ByteArray(2)
        FrameProtocol.readFully(rIn, choice)
        if ((choice[0].toInt() and 0xFF) != 5) {
            sock.close()
            throw IOException("السيرفر لا يدعم SOCKS5")
        }

        when (choice[1].toInt() and 0xFF) {
            0x00 -> { /* لا يتطلب مصادقة */ }
            0x02 -> {
                val u = config.username.toByteArray(Charsets.UTF_8)
                val p = config.password.toByteArray(Charsets.UTF_8)
                if (u.size > 255 || p.size > 255) {
                    sock.close()
                    throw IOException("بيانات دخول SOCKS5 طويلة جداً")
                }
                val auth = ByteArrayOutputStream()
                auth.write(0x01)
                auth.write(u.size)
                auth.write(u)
                auth.write(p.size)
                auth.write(p)
                rOut.write(auth.toByteArray())
                rOut.flush()
                val res = ByteArray(2)
                FrameProtocol.readFully(rIn, res)
                if (res[1].toInt() != 0) {
                    sock.close()
                    throw IOException("رفض سيرفر SOCKS5 اسم المستخدم أو كلمة المرور")
                }
            }
            else -> {
                sock.close()
                throw IOException("طريقة مصادقة SOCKS5 غير مدعومة")
            }
        }
        return sock
    }

    private fun connectViaRemoteSocks5(dstHost: String, dstPort: Int): Socket {
        val sock = openRemoteSocks5Socket()
        try {
            val rIn = sock.getInputStream()
            val rOut = sock.getOutputStream()
            val hostBytes = dstHost.toByteArray(Charsets.US_ASCII)
            if (hostBytes.size > 255) throw IOException("اسم النطاق طويل جداً")

            val req = ByteArrayOutputStream()
            req.write(0x05)
            req.write(0x01) // CONNECT
            req.write(0x00)
            req.write(0x03) // DOMAINNAME
            req.write(hostBytes.size)
            req.write(hostBytes)
            req.write((dstPort ushr 8) and 0xFF)
            req.write(dstPort and 0xFF)
            rOut.write(req.toByteArray())
            rOut.flush()

            val respHdr = ByteArray(4)
            FrameProtocol.readFully(rIn, respHdr)
            if ((respHdr[1].toInt() and 0xFF) != 0x00) {
                throw IOException("فشل اتصال SOCKS5 إلى $dstHost:$dstPort (code=${respHdr[1].toInt() and 0xFF})")
            }
            // قراءة بقية عنوان الربط
            readSocksAddress(rIn, respHdr[3].toInt() and 0xFF)
            sock.soTimeout = 0
            return sock
        } catch (e: Exception) {
            try { sock.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun readSocksAddress(inp: InputStream, atyp: Int): Pair<String, Int> {
        val host = when (atyp) {
            0x01 -> {
                val b = ByteArray(4)
                FrameProtocol.readFully(inp, b)
                InetAddress.getByAddress(b).hostAddress ?: "0.0.0.0"
            }
            0x03 -> {
                val len = inp.read()
                if (len < 0) throw EOFException("عنوان SOCKS5 ناقص")
                val b = ByteArray(len)
                FrameProtocol.readFully(inp, b)
                String(b, Charsets.US_ASCII)
            }
            0x04 -> {
                val b = ByteArray(16)
                FrameProtocol.readFully(inp, b)
                InetAddress.getByAddress(b).hostAddress ?: "::"
            }
            else -> throw IOException("نوع عنوان SOCKS5 غير مدعوم: $atyp")
        }
        val p = ByteArray(2)
        FrameProtocol.readFully(inp, p)
        val port = ((p[0].toInt() and 0xFF) shl 8) or (p[1].toInt() and 0xFF)
        return Pair(host, port)
    }

    private fun relayBidirectional(client: Socket, remote: Socket) {
        val t = Thread {
            copyStream(client.getInputStream(), remote.getOutputStream(), isUpload = true)
            try { remote.shutdownOutput() } catch (_: Exception) {}
        }
        t.start()
        copyStream(remote.getInputStream(), client.getOutputStream(), isUpload = false)
        try { client.shutdownOutput() } catch (_: Exception) {}
        try { t.join(2000) } catch (_: Exception) {}
    }

    private fun copyStream(inp: InputStream, out: OutputStream, isUpload: Boolean) {
        val buf = ByteArray(16 * 1024)
        try {
            while (running.get()) {
                val n = inp.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
                out.flush()
                if (isUpload) TunnelState.addTx(n) else TunnelState.addRx(n)
            }
        } catch (_: Exception) {
        }
    }

    fun close() {
        running.set(false)
        try { localSocksServer?.close() } catch (_: Exception) {}
        try { localHttpServer?.close() } catch (_: Exception) {}
        executor.shutdownNow()
        localSocksServer = null
        localHttpServer = null
    }
}
