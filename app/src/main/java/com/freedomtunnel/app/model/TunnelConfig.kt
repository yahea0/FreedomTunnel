package com.freedomtunnel.app.model

import org.json.JSONObject
import java.util.UUID

enum class TunnelMode(
    val displayName: String,
    val defaultPort: Int,
    val usesTls: Boolean,
    val isFullVpnTunnel: Boolean
) {
    TLS_SNI("TLS / HTTPS (SNI)", 443, true, true),
    WSS("WebSocket Secure (WSS)", 443, true, true),
    WS("WebSocket (WS)", 80, false, true),
    HTTP_TUNNEL("HTTP Tunnel (Payload)", 80, false, true),
    UDP_TUNNEL("UDP Tunnel", 1194, false, true),
    DNS_TUNNEL("DNS Tunnel (TXT/Base32)", 53, false, true),
    SOCKS5_PROXY("SOCKS5 Proxy (جسر محلي)", 1080, false, false);

    companion object {
        fun fromName(value: String?): TunnelMode {
            return entries.firstOrNull { it.name == value } ?: TLS_SNI
        }

        fun fromDisplayName(display: String): TunnelMode {
            return entries.firstOrNull { it.displayName == display } ?: TLS_SNI
        }
    }
}

data class TunnelConfig(
    val id: String = UUID.randomUUID().toString(),
    val profileName: String = "السيرفر الافتراضي",
    val serverHost: String = "",
    val serverPort: Int = 443,
    val mode: TunnelMode = TunnelMode.TLS_SNI,
    val sniHost: String = "",
    val httpHost: String = "",
    val wsPath: String = "/tunnel",
    val customHttpPayload: String = "",
    val dnsDomain: String = "",
    val dnsResolver: String = "",
    val username: String = "",
    val password: String = "",
    val mtu: Int = 1400,
    val dnsPrimary: String = "8.8.8.8",
    val dnsSecondary: String = "1.1.1.1",
    val allowInsecureTls: Boolean = false,
    val bypassLan: Boolean = true,
    val autoReconnect: Boolean = true,
    val localSocksPort: Int = 1080,
    val localHttpPort: Int = 8080
) {
    fun effectiveSni(): String = sniHost.trim().ifEmpty { serverHost.trim() }

    fun effectiveHttpHost(): String = httpHost.trim().ifEmpty { serverHost.trim() }

    fun effectivePath(): String {
        val raw = wsPath.trim().ifEmpty { "/tunnel" }
        return if (raw.startsWith("/")) raw else "/$raw"
    }

    fun effectiveDnsTarget(): String = dnsResolver.trim().ifEmpty { serverHost.trim() }

    fun clampedMtu(): Int {
        val maxForMode = when (mode) {
            TunnelMode.DNS_TUNNEL -> 1200
            TunnelMode.UDP_TUNNEL -> 1280
            else -> 1500
        }
        return mtu.coerceIn(576, maxForMode)
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("profileName", profileName)
        put("serverHost", serverHost)
        put("serverPort", serverPort)
        put("mode", mode.name)
        put("sniHost", sniHost)
        put("httpHost", httpHost)
        put("wsPath", wsPath)
        put("customHttpPayload", customHttpPayload)
        put("dnsDomain", dnsDomain)
        put("dnsResolver", dnsResolver)
        put("username", username)
        put("password", password)
        put("mtu", mtu)
        put("dnsPrimary", dnsPrimary)
        put("dnsSecondary", dnsSecondary)
        put("allowInsecureTls", allowInsecureTls)
        put("bypassLan", bypassLan)
        put("autoReconnect", autoReconnect)
        put("localSocksPort", localSocksPort)
        put("localHttpPort", localHttpPort)
    }

    companion object {
        fun fromJson(json: JSONObject, generateNewId: Boolean = false): TunnelConfig {
            val id = if (generateNewId) {
                UUID.randomUUID().toString()
            } else {
                json.optString("id").ifBlank { UUID.randomUUID().toString() }
            }
            val mode = TunnelMode.fromName(json.optString("mode"))
            val port = json.optInt("serverPort", mode.defaultPort).coerceIn(1, 65535)
            return TunnelConfig(
                id = id,
                profileName = json.optString("profileName", "بروفايل"),
                serverHost = json.optString("serverHost", ""),
                serverPort = port,
                mode = mode,
                sniHost = json.optString("sniHost", ""),
                httpHost = json.optString("httpHost", ""),
                wsPath = json.optString("wsPath", "/tunnel"),
                customHttpPayload = json.optString("customHttpPayload", ""),
                dnsDomain = json.optString("dnsDomain", ""),
                dnsResolver = json.optString("dnsResolver", ""),
                username = json.optString("username", ""),
                password = json.optString("password", ""),
                mtu = json.optInt("mtu", 1400).coerceIn(576, 1500),
                dnsPrimary = json.optString("dnsPrimary", "8.8.8.8").ifBlank { "8.8.8.8" },
                dnsSecondary = json.optString("dnsSecondary", "1.1.1.1").ifBlank { "1.1.1.1" },
                allowInsecureTls = json.optBoolean("allowInsecureTls", false),
                bypassLan = json.optBoolean("bypassLan", true),
                autoReconnect = json.optBoolean("autoReconnect", true),
                localSocksPort = json.optInt("localSocksPort", 1080).coerceIn(1024, 65535),
                localHttpPort = json.optInt("localHttpPort", 8080).coerceIn(1024, 65535)
            )
        }
    }
}
