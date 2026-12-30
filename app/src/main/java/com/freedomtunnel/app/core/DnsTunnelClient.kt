package com.freedomtunnel.app.core

import android.util.Base64
import com.freedomtunnel.app.model.TunnelConfig
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private data class DnsChunkMsg(
    val typeChar: Char,
    val data: ByteArray
)

private data class DnsDownReassembly(
    val total: Int,
    val createdAt: Long,
    val frameType: Int,
    val parts: Array<ByteArray?> = arrayOfNulls(total)
)

class DnsTunnelClient(
    private val config: TunnelConfig,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val onPacketFromServer: (ByteArray) -> Unit,
    private val onDisconnected: (String) -> Unit
) {
    private val domain = config.dnsDomain.trim().trim('.').lowercase(Locale.US)
    private val rng = SecureRandom()
    private val msgSeq = AtomicInteger(rng.nextInt(0xFFFF) + 1)
    private val txIdSeq = AtomicInteger(rng.nextInt(0xFFFF) + 1)
    private val running = AtomicBoolean(false)

    private var socket: DatagramSocket? = null
    private var sessionHex = "0000"
    private val outgoingQueue = LinkedBlockingQueue<DnsChunkMsg>(256)
    private val reassemblyMap = ConcurrentHashMap<Int, DnsDownReassembly>()
    private var workerThread: Thread? = null
    private var lastActivityMs = 0L

    fun connect(): TunnelSessionInfo {
        if (domain.isEmpty()) throw IOException("يرجى إدخال نطاق DNS Tunnel (مثال: t.example.com)")
        val resolverHost = config.effectiveDnsTarget()
        if (resolverHost.isEmpty()) throw IOException("يرجى إدخال عنوان السيرفر أو DNS Resolver")

        val resolverAddr = InetAddress.getByName(resolverHost)
        val ds = DatagramSocket()
        protectSocket(ds)
        ds.connect(InetSocketAddress(resolverAddr, config.serverPort))
        ds.soTimeout = 1800
        socket = ds

        val authPayload = JSONObject().apply {
            put("user", config.username)
            put("pass", config.password)
            put("mtu", config.clampedMtu())
            put("ver", 1)
        }.toString().toByteArray(Charsets.UTF_8)

        TunnelState.log(LogLevel.INFO, "بدء مصادقة DNS Tunnel عبر $resolverHost:${config.serverPort} ($domain)")
        val authChunks = splitForUpload(authPayload)
        val msgId = nextMsgId()
        var sessionInfo: TunnelSessionInfo? = null

        for (idx in authChunks.indices) {
            val qname = buildQname("0000", 'a', msgId, idx, authChunks.size, authChunks[idx])
            val down = queryWithRetry(qname, retries = 3)
                ?: throw IOException("لا يوجد رد TXT من نطاق DNS Tunnel")
            if (down.frameType == FrameProtocol.TYPE_AUTH_ERR) {
                throw IOException(String(down.payload, Charsets.UTF_8).ifBlank { "فشل مصادقة DNS Tunnel" })
            }
            if (down.frameType == FrameProtocol.TYPE_AUTH_OK) {
                val obj = JSONObject(String(down.payload, Charsets.UTF_8))
                val sidInt = obj.optInt("sid", 0)
                if (sidInt <= 0) throw IOException("معرف جلسة DNS غير صالح")
                sessionHex = String.format(Locale.US, "%04x", sidInt and 0xFFFF)
                sessionInfo = TunnelSessionInfo(
                    assignedIp = obj.optString("ip", "10.8.0.2"),
                    netmask = obj.optString("netmask", "255.255.255.0"),
                    mtu = obj.optInt("mtu", config.clampedMtu()).coerceIn(576, 1200),
                    dns = obj.optString("dns", config.dnsPrimary).ifBlank { config.dnsPrimary }
                )
            }
        }

        val finalSession = sessionInfo ?: throw IOException("لم تكتمل مصادقة DNS Tunnel")
        lastActivityMs = System.currentTimeMillis()
        running.set(true)
        startWorker()
        return finalSession
    }

    fun sendPacket(ipPacket: ByteArray) {
        if (!running.get()) return
        outgoingQueue.offer(DnsChunkMsg('d', ipPacket))
        TunnelState.addTx(ipPacket.size)
    }

    private fun startWorker() {
        workerThread = Thread({
            var idleMs = 80L
            var lastPingMs = System.currentTimeMillis()
            try {
                while (running.get()) {
                    pruneExpiredReassembly()
                    val msg = outgoingQueue.poll(idleMs, TimeUnit.MILLISECONDS)
                    if (msg != null) {
                        idleMs = 20L
                        val chunks = splitForUpload(msg.data)
                        val msgId = nextMsgId()
                        for (idx in chunks.indices) {
                            if (!running.get()) break
                            val qname = buildQname(sessionHex, msg.typeChar, msgId, idx, chunks.size, chunks[idx])
                            val resp = queryWithRetry(qname, retries = 2) ?: continue
                            lastActivityMs = System.currentTimeMillis()
                            handleDownstream(resp)
                            if (resp.hasMore) idleMs = 0L
                        }
                    } else {
                        val now = System.currentTimeMillis()
                        val typeChar = if (now - lastPingMs > 12_000L) {
                            lastPingMs = now
                            'k'
                        } else {
                            'p'
                        }
                        val payload = if (typeChar == 'k') {
                            ByteBuffer.allocate(8).putLong(now).array()
                        } else {
                            ByteArray(0)
                        }
                        val qname = buildQname(sessionHex, typeChar, nextMsgId(), 0, 1, payload)
                        val resp = queryWithRetry(qname, retries = 1)
                        if (resp != null) {
                            lastActivityMs = System.currentTimeMillis()
                            val hadData = resp.frameType != FrameProtocol.TYPE_NONE || resp.hasMore
                            handleDownstream(resp)
                            idleMs = if (resp.hasMore) 0L else if (hadData) 40L else (idleMs + 60L).coerceAtMost(450L)
                        } else {
                            idleMs = (idleMs + 100L).coerceAtMost(600L)
                            if (System.currentTimeMillis() - lastActivityMs > 60_000L) {
                                throw IOException("انقطع رد DNS Tunnel")
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                if (running.getAndSet(false)) {
                    onDisconnected(e.message ?: "انقطع نفق DNS")
                }
            }
        }, "FT-DnsWorker").apply { isDaemon = true; start() }
    }

    private data class DownPacket(
        val hasMore: Boolean,
        val frameType: Int,
        val payload: ByteArray
    )

    private fun handleDownstream(packet: DownPacket) {
        when (packet.frameType) {
            FrameProtocol.TYPE_IP_PACKET -> {
                if (packet.payload.isNotEmpty()) {
                    TunnelState.addRx(packet.payload.size)
                    onPacketFromServer(packet.payload)
                }
            }
            FrameProtocol.TYPE_PONG -> {
                if (packet.payload.size == 8) {
                    val sent = ByteBuffer.wrap(packet.payload).long
                    TunnelState.setLatency((System.currentTimeMillis() - sent).coerceAtLeast(0L))
                }
            }
            FrameProtocol.TYPE_CLOSE -> throw IOException("أغلق سيرفر DNS الجلسة")
        }
    }

    private fun splitForUpload(data: ByteArray): List<ByteArray> {
        if (data.isEmpty()) return listOf(ByteArray(0))
        // header label(13) + dot(1) + domain + dots between labels
        val maxB32 = (220 - 14 - (domain.length + 1) - 4).coerceAtLeast(32)
        val rawChunkSize = ((maxB32 * 5) / 8).coerceIn(20, 100)
        val out = mutableListOf<ByteArray>()
        var offset = 0
        while (offset < data.size) {
            val end = (offset + rawChunkSize).coerceAtMost(data.size)
            out.add(data.copyOfRange(offset, end))
            offset = end
        }
        return out
    }

    private fun buildQname(
        sidHex: String,
        typeChar: Char,
        msgId: Int,
        idx: Int,
        total: Int,
        chunk: ByteArray
    ): String {
        val header = String.format(Locale.US, "%s%c%04x%02x%02x", sidHex, typeChar, msgId, idx, total)
        val b32 = Base32Codec.encodeLowerNoPad(chunk)
        val sb = StringBuilder(header)
        var pos = 0
        while (pos < b32.length) {
            val end = (pos + 50).coerceAtMost(b32.length)
            sb.append('.').append(b32, pos, end)
            pos = end
        }
        sb.append('.').append(domain)
        return sb.toString()
    }

    private fun queryWithRetry(qname: String, retries: Int): DownPacket? {
        val ds = socket ?: return null
        val recvBuf = ByteArray(2048)

        for (attempt in 0..retries) {
            val txId = txIdSeq.incrementAndGet() and 0xFFFF
            val query = buildDnsTxtQuery(txId, qname)
            try {
                ds.send(DatagramPacket(query, query.size))
                val dp = DatagramPacket(recvBuf, recvBuf.size)
                ds.receive(dp)
                if (dp.length < 12) continue
                val respId = ((recvBuf[0].toInt() and 0xFF) shl 8) or (recvBuf[1].toInt() and 0xFF)
                if (respId != txId) continue
                val txt = parseFirstTxtRecord(recvBuf, dp.length) ?: return DownPacket(false, FrameProtocol.TYPE_NONE, ByteArray(0))
                if (txt.isEmpty()) return DownPacket(false, FrameProtocol.TYPE_NONE, ByteArray(0))
                return decodeServerChunk(txt)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                continue
            }
        }
        return null
    }

    private fun decodeServerChunk(txtBase64: String): DownPacket? {
        val raw = try {
            Base64.decode(txtBase64.trim(), Base64.DEFAULT)
        } catch (_: Exception) {
            return null
        }
        if (raw.size < 8) return null
        val flags = raw[0].toInt() and 0xFF
        val hasMore = (flags and 0x01) != 0
        val msgId = ((raw[1].toInt() and 0xFF) shl 8) or (raw[2].toInt() and 0xFF)
        val idx = raw[3].toInt() and 0xFF
        val total = raw[4].toInt() and 0xFF
        val frameType = raw[5].toInt() and 0xFF
        val chunkLen = ((raw[6].toInt() and 0xFF) shl 8) or (raw[7].toInt() and 0xFF)
        if (8 + chunkLen > raw.size || total == 0 || idx >= total) return null
        val chunk = raw.copyOfRange(8, 8 + chunkLen)

        if (total == 1) {
            return DownPacket(hasMore, frameType, chunk)
        }

        val entry = reassemblyMap.getOrPut(msgId) {
            DnsDownReassembly(total = total, createdAt = System.currentTimeMillis(), frameType = frameType)
        }
        val complete = synchronized(entry) {
            if (idx < entry.parts.size) entry.parts[idx] = chunk
            if (entry.parts.all { it != null }) {
                val merged = ByteArrayOutputStream()
                for (p in entry.parts) merged.write(p!!)
                merged.toByteArray()
            } else null
        }
        return if (complete != null) {
            reassemblyMap.remove(msgId)
            DownPacket(hasMore, frameType, complete)
        } else {
            DownPacket(hasMore, FrameProtocol.TYPE_NONE, ByteArray(0))
        }
    }

    private fun pruneExpiredReassembly() {
        val now = System.currentTimeMillis()
        val it = reassemblyMap.entries.iterator()
        while (it.hasNext()) {
            if (now - it.next().value.createdAt > 15_000L) it.remove()
        }
    }

    private fun nextMsgId(): Int = (msgSeq.incrementAndGet() and 0xFFFF).let { if (it == 0) 1 else it }

    private fun buildDnsTxtQuery(txId: Int, qname: String): ByteArray {
        val out = ByteArrayOutputStream(256)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0

        for (label in qname.split('.')) {
            if (label.isEmpty()) continue
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size and 0xFF)
            out.write(bytes)
        }
        out.write(0x00)
        out.write(0x00); out.write(0x10) // QTYPE = TXT (16)
        out.write(0x00); out.write(0x01) // QCLASS = IN (1)
        return out.toByteArray()
    }

    private fun parseFirstTxtRecord(data: ByteArray, length: Int): String? {
        if (length < 12) return null
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        if (anCount <= 0) return null

        var pos = 12
        repeat(qdCount) {
            pos = skipDnsName(data, pos, length)
            pos += 4 // QTYPE + QCLASS
            if (pos > length) return null
        }

        repeat(anCount) {
            pos = skipDnsName(data, pos, length)
            if (pos + 10 > length) return null
            val type = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val rdLen = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > length) return null

            if (type == 16) {
                val sb = StringBuilder()
                var r = pos
                val end = pos + rdLen
                while (r < end) {
                    val strLen = data[r].toInt() and 0xFF
                    r++
                    if (r + strLen > end) break
                    sb.append(String(data, r, strLen, Charsets.US_ASCII))
                    r += strLen
                }
                return sb.toString()
            }
            pos += rdLen
        }
        return null
    }

    private fun skipDnsName(data: ByteArray, start: Int, length: Int): Int {
        var pos = start
        while (pos < length) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) return pos + 2
            pos += 1 + len
        }
        return length
    }

    fun close() {
        val wasRunning = running.getAndSet(false)
        if (wasRunning && sessionHex != "0000") {
            try {
                val qname = buildQname(sessionHex, 'c', nextMsgId(), 0, 1, ByteArray(0))
                queryWithRetry(qname, retries = 0)
            } catch (_: Exception) {
            }
        }
        try {
            socket?.close()
        } catch (_: Exception) {
        }
        workerThread?.interrupt()
        socket = null
    }
}
