package com.freedomtunnel.app.core

import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object TlsHelper {

    fun wrapWithTls(
        plainSocket: Socket,
        sniHost: String,
        port: Int,
        allowInsecure: Boolean,
        timeoutMs: Int = 12000
    ): SSLSocket {
        val ctx = SSLContext.getInstance("TLS")
        if (allowInsecure) {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            ctx.init(null, trustAll, SecureRandom())
        } else {
            ctx.init(null, null, SecureRandom())
        }

        val sslSocket = ctx.socketFactory.createSocket(
            plainSocket,
            sniHost.ifBlank { plainSocket.inetAddress.hostAddress },
            port,
            true
        ) as SSLSocket

        sslSocket.soTimeout = timeoutMs
        val cleanSni = sniHost.trim()
        if (cleanSni.isNotEmpty() && !isIpAddress(cleanSni)) {
            val params = sslSocket.sslParameters
            params.serverNames = listOf(SNIHostName(cleanSni))
            sslSocket.sslParameters = params
        }

        val supported = sslSocket.supportedProtocols.toSet()
        val preferred = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
        if (preferred.isNotEmpty()) {
            sslSocket.enabledProtocols = preferred.toTypedArray()
        }

        sslSocket.startHandshake()
        return sslSocket
    }

    private fun isIpAddress(value: String): Boolean {
        if (value.contains(":")) return true
        val parts = value.split(".")
        if (parts.size != 4) return false
        return parts.all {
            val n = it.toIntOrNull()
            n != null && n in 0..255
        }
    }
}
