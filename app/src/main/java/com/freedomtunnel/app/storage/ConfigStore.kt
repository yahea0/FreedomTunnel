package com.freedomtunnel.app.storage

import android.content.Context
import com.freedomtunnel.app.model.TunnelConfig
import org.json.JSONArray
import org.json.JSONObject

class ConfigStore(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadProfiles(): MutableList<TunnelConfig> {
        val raw = prefs.getString(KEY_PROFILES, null)
        if (raw.isNullOrBlank()) {
            val defaultProfile = TunnelConfig()
            saveProfiles(listOf(defaultProfile))
            setActiveProfileId(defaultProfile.id)
            return mutableListOf(defaultProfile)
        }

        val list = mutableListOf<TunnelConfig>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                list.add(TunnelConfig.fromJson(obj))
            }
        } catch (_: Exception) {
            list.clear()
        }

        if (list.isEmpty()) {
            val defaultProfile = TunnelConfig()
            saveProfiles(listOf(defaultProfile))
            setActiveProfileId(defaultProfile.id)
            list.add(defaultProfile)
        }
        return list
    }

    fun saveProfiles(profiles: List<TunnelConfig>) {
        val arr = JSONArray()
        profiles.forEach { arr.put(it.toJson()) }
        prefs.edit().putString(KEY_PROFILES, arr.toString()).apply()
    }

    fun getActiveProfileId(): String? = prefs.getString(KEY_ACTIVE_ID, null)

    fun setActiveProfileId(id: String) {
        prefs.edit().putString(KEY_ACTIVE_ID, id).apply()
    }

    fun getActiveConfig(): TunnelConfig {
        val profiles = loadProfiles()
        val activeId = getActiveProfileId()
        return profiles.firstOrNull { it.id == activeId } ?: profiles.first()
    }

    fun upsertAndActivate(config: TunnelConfig): List<TunnelConfig> {
        val profiles = loadProfiles()
        val idx = profiles.indexOfFirst { it.id == config.id }
        if (idx >= 0) {
            profiles[idx] = config
        } else {
            profiles.add(config)
        }
        saveProfiles(profiles)
        setActiveProfileId(config.id)
        return profiles
    }

    fun deleteProfile(id: String): List<TunnelConfig> {
        val profiles = loadProfiles()
        profiles.removeAll { it.id == id }
        if (profiles.isEmpty()) {
            profiles.add(TunnelConfig())
        }
        saveProfiles(profiles)
        setActiveProfileId(profiles.first().id)
        return profiles
    }

    fun exportConfigJson(config: TunnelConfig): String {
        return config.toJson().toString(2)
    }

    fun importConfigJson(rawJson: String): TunnelConfig {
        val obj = JSONObject(rawJson.trim())
        return TunnelConfig.fromJson(obj, generateNewId = true)
    }

    companion object {
        private const val PREFS_NAME = "freedom_tunnel_prefs"
        private const val KEY_PROFILES = "profiles_json"
        private const val KEY_ACTIVE_ID = "active_profile_id"
    }
}
