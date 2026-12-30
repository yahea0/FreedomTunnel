package com.freedomtunnel.app.core

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.SecureRandom

class WebSocketStream(
    private val input: InputStream,
    private val output: OutputStream
) {
    private val writeLock = Any()
    private val random = SecureRandom()

    fun performClientHandshake(hostHeader: String, path: String) {
        val keyBytes = ByteArray(16)
        random.nextBytes(keyBytes)
        val wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP)

        val req = buildString {
            append("GET ").append(path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
            append("Sec-WebSocket-Version: 13\r\n")
            append("User-Agent: FreedomTunnel/1.0\r\n")
            append("\r\n")
        }

        synchronized(writeLock) {
            output.write(req.toByteArray(Charsets.US_ASCII))
            output.flush()
        }

        val headerText = readHttpHeaderBytes(input)
        val lines = headerText.split("\r\n")
        val statusLine = lines.firstOrNull().orEmpty()
        if (!statusLine.contains(" 101 ")) {
            throw IOException("فشل تفاوض WebSocket: $statusLine")
        }

        val expectedAccept = computeAccept(wsKey)
        val acceptHeader = lines.firstOrNull {
            it.startsWith("Sec-WebSocket-Accept:", ignoreCase = true)
        }?.substringAfter(":")?.trim()

        if (acceptHeader != null && acceptHeader != expectedAccept) {
            throw IOException("قيمة Sec-WebSocket-Accept غير مطابقة")
        }
    }

    fun sendBinary(data: ByteArray) {
        sendFrame(0x02, data)
    }

    fun sendClose() {
        try {
            sendFrame(0x08, ByteArray(0))
        } catch (_: Exception) {
        }
    }

    private fun sendFrame(opcode: Int, payload: ByteArray) {
        val mask = ByteArray(4)
        random.nextBytes(mask)
        val len = payload.size
        val header = ByteArrayOutputStream(14)

        header.write(0x80 or (opcode and 0x0F))
        when {
            len <= 125 -> header.write(0x80 or len)
            len <= 65535 -> {
                header.write(0x80 or 126)
                header.write((len ushr 8) and 0xFF)
                header.write(len and 0xFF)
            }
            else -> {
                header.write(0x80 or 127)
                for (shift in 56 downTo 0 step 8) {
                    header.write(((len.toLong() ushr shift) and 0xFFL).toInt())
                }
            }
        }
        header.write(mask)

        val masked = ByteArray(len)
        for (i in 0 until len) {
            masked[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
        }

        synchronized(writeLock) {
            output.write(header.toByteArray())
            output.write(masked)
            output.flush()
        }
    }

    fun readBinaryMessage(): ByteArray {
        var assembly: ByteArrayOutputStream? = null
        while (true) {
            val b0 = input.read()
            val b1 = input.read()
            if (b0 < 0 || b1 < 0) throw EOFException("أغلق السيرفر قناة WebSocket")

            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var payloadLen = (b1 and 0x7F).toLong()

            when (payloadLen) {
                126L -> {
                    val ext = ByteArray(2)
                    FrameProtocol.readFully(input, ext)
                    payloadLen = (((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)).toLong()
                }
                127L -> {
                    val ext = ByteArray(8)
                    FrameProtocol.readFully(input, ext)
                    var v = 0L
                    for (i in 0 until 8) {
                        v = (v shl 8) or (ext[i].toLong() and 0xFFL)
                    }
                    payloadLen = v
                }
            }

            if (payloadLen > FrameProtocol.MAX_FRAME_SIZE + 128L) {
                throw IOException("حجم رسالة WebSocket غير مقبول: $payloadLen")
            }

            val maskKey = if (masked) {
                val m = ByteArray(4)
                FrameProtocol.readFully(input, m)
                m
            } else null

            val body = ByteArray(payloadLen.toInt())
            if (body.isNotEmpty()) {
                FrameProtocol.readFully(input, body)
                if (maskKey != null) {
                    for (i in body.indices) {
                        body[i] = (body[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                    }
                }
            }

            when (opcode) {
                0x08 -> throw EOFException("تم إغلاق جلسة WebSocket")
                0x09 -> sendFrame(0x0A, body) // PING -> PONG
                0x0A -> { /* ignore PONG */ }
                0x02, 0x01 -> {
                    if (fin && assembly == null) return body
                    val buf = ByteArrayOutputStream()
                    buf.write(body)
                    assembly = buf
                    if (fin) return buf.toByteArray()
                }
                0x00 -> {
                    val buf = assembly ?: continue
                    buf.write(body)
                    if (fin) return buf.toByteArray()
                }
            }
        }
    }

    private fun computeAccept(key: String): String {
        val magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        val sha1 = MessageDigest.getInstance("SHA-1")
            .digest((key.trim() + magic).toByteArray(Charsets.US_ASCII))
        return Base64.encodeToString(sha1, Base64.NO_WRAP)
    }

    companion object {
        fun readHttpHeaderBytes(input: InputStream, maxBytes: Int = 16384): String {
            val out = ByteArrayOutputStream()
            var matchState = 0
            while (out.size() < maxBytes) {
                val b = input.read()
                if (b < 0) throw EOFException("انتهى رد HTTP قبل اكتمال الترويسات")
                out.write(b)
                matchState = when {
                    matchState == 0 && b == '\r'.code -> 1
                    matchState == 1 && b == '\n'.code -> 2
                    matchState == 2 && b == '\r'.code -> 3
                    matchState == 3 && b == '\n'.code -> 4
                    b == '\r'.code -> 1
                    else -> 0
                }
                if (matchState == 4) {
                    return out.toString("ISO-8859-1")
                }
            }
            throw IOException("ترويسة HTTP طويلة جداً")
        }
    }
}
