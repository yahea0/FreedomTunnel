package com.freedomtunnel.app.core

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

data class TunnelFrame(val type: Int, val payload: ByteArray)

object FrameProtocol {
    const val TYPE_NONE = 0x00
    const val TYPE_AUTH_REQ = 0x01
    const val TYPE_AUTH_OK = 0x02
    const val TYPE_AUTH_ERR = 0x03
    const val TYPE_IP_PACKET = 0x04
    const val TYPE_PING = 0x05
    const val TYPE_PONG = 0x06
    const val TYPE_CLOSE = 0x07

    const val MAX_FRAME_SIZE = 65535

    fun readFully(input: InputStream, buffer: ByteArray, offset: Int = 0, length: Int = buffer.size) {
        var readTotal = 0
        while (readTotal < length) {
            val n = input.read(buffer, offset + readTotal, length - readTotal)
            if (n < 0) throw EOFException("انقطع الاتصال من الطرف البعيد")
            readTotal += n
        }
    }

    fun writeFrame(out: OutputStream, type: Int, payload: ByteArray) {
        if (payload.size > MAX_FRAME_SIZE) {
            throw IOException("حجم الإطار أكبر من الحد المسموح: ${payload.size}")
        }
        val packet = ByteArray(3 + payload.size)
        packet[0] = (type and 0xFF).toByte()
        packet[1] = ((payload.size ushr 8) and 0xFF).toByte()
        packet[2] = (payload.size and 0xFF).toByte()
        System.arraycopy(payload, 0, packet, 3, payload.size)
        out.write(packet)
        out.flush()
    }

    fun readFrame(input: InputStream): TunnelFrame {
        val header = ByteArray(3)
        readFully(input, header, 0, 3)
        val type = header[0].toInt() and 0xFF
        val len = ((header[1].toInt() and 0xFF) shl 8) or (header[2].toInt() and 0xFF)
        if (len > MAX_FRAME_SIZE) {
            throw IOException("طول إطار غير صالح: $len")
        }
        val payload = ByteArray(len)
        if (len > 0) {
            readFully(input, payload, 0, len)
        }
        return TunnelFrame(type, payload)
    }

    fun encodeFrameBytes(type: Int, payload: ByteArray): ByteArray {
        if (payload.size > MAX_FRAME_SIZE) {
            throw IOException("حجم الإطار أكبر من الحد المسموح")
        }
        val buf = ByteArray(3 + payload.size)
        buf[0] = (type and 0xFF).toByte()
        buf[1] = ((payload.size ushr 8) and 0xFF).toByte()
        buf[2] = (payload.size and 0xFF).toByte()
        System.arraycopy(payload, 0, buf, 3, payload.size)
        return buf
    }

    fun decodeFrameBytes(raw: ByteArray): TunnelFrame {
        if (raw.size < 3) throw IOException("إطار تالف")
        val type = raw[0].toInt() and 0xFF
        val len = ((raw[1].toInt() and 0xFF) shl 8) or (raw[2].toInt() and 0xFF)
        if (3 + len > raw.size) throw IOException("إطار ناقص البيانات")
        val payload = raw.copyOfRange(3, 3 + len)
        return TunnelFrame(type, payload)
    }
}

object Base32Codec {
    private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

    fun encodeLowerNoPad(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val index = (buffer shr (bitsLeft - 5)) and 0x1F
                sb.append(ALPHABET[index])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            val index = (buffer shl (5 - bitsLeft)) and 0x1F
            sb.append(ALPHABET[index])
        }
        return sb.toString()
    }

    fun decode(input: String): ByteArray {
        val clean = input.lowercase().replace("=", "")
        if (clean.isEmpty()) return ByteArray(0)
        val out = ByteArrayOutputStream((clean.length * 5) / 8 + 1)
        var buffer = 0
        var bitsLeft = 0
        for (ch in clean) {
            val val5 = when (ch) {
                in 'a'..'z' -> ch - 'a'
                in '2'..'7' -> 26 + (ch - '2')
                else -> throw IllegalArgumentException("حرف Base32 غير صالح: $ch")
            }
            buffer = (buffer shl 5) or val5
            bitsLeft += 5
            if (bitsLeft >= 8) {
                out.write((buffer shr (bitsLeft - 8)) and 0xFF)
                bitsLeft -= 8
            }
        }
        return out.toByteArray()
    }
}
