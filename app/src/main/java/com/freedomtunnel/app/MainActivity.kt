package com.freedomtunnel.app

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.freedomtunnel.app.core.ConnectionStatus
import com.freedomtunnel.app.core.LogLevel
import com.freedomtunnel.app.core.TlsHelper
import com.freedomtunnel.app.core.TunnelState
import com.freedomtunnel.app.databinding.ActivityMainBinding
import com.freedomtunnel.app.model.TunnelConfig
import com.freedomtunnel.app.model.TunnelMode
import com.freedomtunnel.app.storage.ConfigStore
import com.freedomtunnel.app.vpn.TunnelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var configStore: ConfigStore
    private var profiles: MutableList<TunnelConfig> = mutableListOf()
    private var currentConfig: TunnelConfig = TunnelConfig()
    private var activeTab = 0

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            launchVpnService()
        } else {
            TunnelState.log(LogLevel.WARN, "تم إلغاء إذن VPN من المستخدم")
            toast("يجب منح صلاحية VPN لبدء الاتصال")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* يعمل التطبيق حتى لو رُفض، لكن الإشعار أفضل على Android 13 */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        configStore = ConfigStore(this)
        loadProfilesIntoUi()
        setupDropdowns()
        setupClickListeners()
        observeTunnelState()
        requestNotificationPermissionIfNeeded()

        TunnelState.log(LogLevel.INFO, "تم تشغيل FreedomTunnel (Android ${Build.VERSION.RELEASE})")
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun loadProfilesIntoUi() {
        profiles = configStore.loadProfiles()
        currentConfig = configStore.getActiveConfig()
        bindConfigToForm(currentConfig)
        refreshProfileDropdown()
        updateHomeSummary(currentConfig)
    }

    private fun refreshProfileDropdown() {
        val names = profiles.map { it.profileName }
        val adapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, names)
        binding.ddProfile.setAdapter(adapter)
        binding.ddProfile.setText(currentConfig.profileName, false)
    }

    private fun setupDropdowns() {
        val modes = TunnelMode.entries.map { it.displayName }
        val modeAdapter = ArrayAdapter(this, android.R.layout.simple_dropdown_item_1line, modes)
        binding.ddMode.setAdapter(modeAdapter)

        binding.ddMode.setOnItemClickListener { _, _, position, _ ->
            val selected = TunnelMode.entries[position]
            val currentPort = binding.etServerPort.text?.toString()?.toIntOrNull()
            val isDefaultPort = TunnelMode.entries.any { it.defaultPort == currentPort }
            if (currentPort == null || isDefaultPort) {
                binding.etServerPort.setText(selected.defaultPort.toString())
            }
        }

        binding.ddProfile.setOnItemClickListener { _, _, position, _ ->
            if (position in profiles.indices) {
                currentConfig = profiles[position]
                configStore.setActiveProfileId(currentConfig.id)
                bindConfigToForm(currentConfig)
                updateHomeSummary(currentConfig)
                toast("تم تفعيل: ${currentConfig.profileName}")
            }
        }
    }

    private fun bindConfigToForm(cfg: TunnelConfig) {
        binding.etProfileName.setText(cfg.profileName)
        binding.ddMode.setText(cfg.mode.displayName, false)
        binding.etServerHost.setText(cfg.serverHost)
        binding.etServerPort.setText(cfg.serverPort.toString())
        binding.etSniHost.setText(cfg.sniHost)
        binding.etHttpHost.setText(cfg.httpHost)
        binding.etWsPath.setText(cfg.wsPath)
        binding.etCustomPayload.setText(cfg.customHttpPayload)
        binding.etDnsDomain.setText(cfg.dnsDomain)
        binding.etDnsResolver.setText(cfg.dnsResolver)
        binding.etUsername.setText(cfg.username)
        binding.etPassword.setText(cfg.password)
        binding.etMtu.setText(cfg.mtu.toString())
        binding.etDnsPrimary.setText(cfg.dnsPrimary)
        binding.etDnsSecondary.setText(cfg.dnsSecondary)
        binding.etLocalSocksPort.setText(cfg.localSocksPort.toString())
        binding.etLocalHttpPort.setText(cfg.localHttpPort.toString())
        binding.swAllowInsecure.isChecked = cfg.allowInsecureTls
        binding.swBypassLan.isChecked = cfg.bypassLan
        binding.swAutoReconnect.isChecked = cfg.autoReconnect
    }

    private fun readConfigFromForm(): TunnelConfig {
        val mode = TunnelMode.fromDisplayName(binding.ddMode.text?.toString().orEmpty())
        val port = binding.etServerPort.text?.toString()?.toIntOrNull()?.coerceIn(1, 65535)
            ?: mode.defaultPort
        val mtu = binding.etMtu.text?.toString()?.toIntOrNull()?.coerceIn(576, 1500) ?: 1400
        val socksPort = binding.etLocalSocksPort.text?.toString()?.toIntOrNull()?.coerceIn(1024, 65535) ?: 1080
        val httpPort = binding.etLocalHttpPort.text?.toString()?.toIntOrNull()?.coerceIn(1024, 65535) ?: 8080

        return currentConfig.copy(
            profileName = binding.etProfileName.text?.toString()?.trim().orEmpty().ifBlank { "بروفايل" },
            mode = mode,
            serverHost = binding.etServerHost.text?.toString()?.trim().orEmpty(),
            serverPort = port,
            sniHost = binding.etSniHost.text?.toString()?.trim().orEmpty(),
            httpHost = binding.etHttpHost.text?.toString()?.trim().orEmpty(),
            wsPath = binding.etWsPath.text?.toString()?.trim().orEmpty().ifBlank { "/tunnel" },
            customHttpPayload = binding.etCustomPayload.text?.toString().orEmpty(),
            dnsDomain = binding.etDnsDomain.text?.toString()?.trim().orEmpty(),
            dnsResolver = binding.etDnsResolver.text?.toString()?.trim().orEmpty(),
            username = binding.etUsername.text?.toString()?.trim().orEmpty(),
            password = binding.etPassword.text?.toString().orEmpty(),
            mtu = mtu,
            dnsPrimary = binding.etDnsPrimary.text?.toString()?.trim().orEmpty().ifBlank { "8.8.8.8" },
            dnsSecondary = binding.etDnsSecondary.text?.toString()?.trim().orEmpty().ifBlank { "1.1.1.1" },
            localSocksPort = socksPort,
            localHttpPort = httpPort,
            allowInsecureTls = binding.swAllowInsecure.isChecked,
            bypassLan = binding.swBypassLan.isChecked,
            autoReconnect = binding.swAutoReconnect.isChecked
        )
    }

    private fun updateHomeSummary(cfg: TunnelConfig) {
        binding.tvActiveProfile.text = cfg.profileName
        val hostPart = cfg.serverHost.ifBlank { "لم يتم ضبط السيرفر" }
        binding.tvActiveSummary.text = "${cfg.mode.displayName} • $hostPart:${cfg.serverPort}"
    }

    private fun setupClickListeners() {
        binding.tabHome.setOnClickListener { switchTab(0) }
        binding.tabSettings.setOnClickListener { switchTab(1) }
        binding.tabLogs.setOnClickListener { switchTab(2) }

        binding.btnBattery.setOnClickListener { openBatteryOptimization() }

        binding.btnConnectCircle.setOnClickListener {
            val status = TunnelState.snapshot.value.status
            if (status == ConnectionStatus.DISCONNECTED) {
                startConnectionFlow()
            } else {
                stopVpnService()
            }
        }

        binding.btnSaveSettings.setOnClickListener {
            val cfg = readConfigFromForm()
            currentConfig = cfg
            profiles = configStore.upsertAndActivate(cfg).toMutableList()
            refreshProfileDropdown()
            updateHomeSummary(cfg)
            TunnelState.log(LogLevel.OK, "تم حفظ البروفايل: ${cfg.profileName}")
            toast("تم حفظ الإعدادات بنجاح")
        }

        binding.btnNewProfile.setOnClickListener {
            val newCfg = TunnelConfig(
                profileName = "سيرفر ${profiles.size + 1}",
                mode = TunnelMode.TLS_SNI,
                serverPort = 443
            )
            currentConfig = newCfg
            profiles = configStore.upsertAndActivate(newCfg).toMutableList()
            bindConfigToForm(newCfg)
            refreshProfileDropdown()
            updateHomeSummary(newCfg)
            toast("تم إنشاء بروفايل جديد")
        }

        binding.btnDeleteProfile.setOnClickListener {
            val name = currentConfig.profileName
            AlertDialog.Builder(this)
                .setTitle("حذف البروفايل")
                .setMessage("هل تريد حذف \"$name\"؟")
                .setPositiveButton("حذف") { _, _ ->
                    profiles = configStore.deleteProfile(currentConfig.id).toMutableList()
                    currentConfig = configStore.getActiveConfig()
                    bindConfigToForm(currentConfig)
                    refreshProfileDropdown()
                    updateHomeSummary(currentConfig)
                    toast("تم الحذف")
                }
                .setNegativeButton("إلغاء", null)
                .show()
        }

        binding.btnExportProfile.setOnClickListener {
            val cfg = readConfigFromForm()
            val json = configStore.exportConfigJson(cfg)
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("FreedomTunnel Profile", json))
            toast("تم نسخ إعدادات البروفايل كـ JSON")
        }

        binding.btnImportProfile.setOnClickListener {
            showImportDialog()
        }

        binding.btnPingTest.setOnClickListener {
            runServerPingTest()
        }

        binding.btnCopyLogs.setOnClickListener {
            val text = binding.tvLogs.text?.toString().orEmpty()
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("FreedomTunnel Logs", text))
            toast("تم نسخ السجل")
        }

        binding.btnClearLogs.setOnClickListener {
            TunnelState.clearLogs()
        }
    }

    private fun switchTab(index: Int) {
        activeTab = index
        binding.viewHome.visibility = if (index == 0) View.VISIBLE else View.GONE
        binding.viewSettings.visibility = if (index == 1) View.VISIBLE else View.GONE
        binding.viewLogs.visibility = if (index == 2) View.VISIBLE else View.GONE

        val activeColor = ContextCompat.getColor(this, R.color.accent_green)
        val inactiveColor = ContextCompat.getColor(this, R.color.tab_inactive)
        val darkText = 0xFF041F17.toInt()
        val lightText = ContextCompat.getColor(this, R.color.text_primary)

        listOf(binding.tabHome, binding.tabSettings, binding.tabLogs).forEachIndexed { idx, btn ->
            val selected = idx == index
            btn.setBackgroundColor(if (selected) activeColor else inactiveColor)
            btn.setTextColor(if (selected) darkText else lightText)
        }
    }

    private fun startConnectionFlow() {
        val cfg = if (activeTab == 1) {
            readConfigFromForm().also {
                currentConfig = it
                profiles = configStore.upsertAndActivate(it).toMutableList()
                refreshProfileDropdown()
                updateHomeSummary(it)
            }
        } else {
            configStore.getActiveConfig()
        }

        if (cfg.serverHost.isBlank() && cfg.mode != TunnelMode.DNS_TUNNEL) {
            toast("أدخل عنوان السيرفر أولاً في الإعدادات")
            switchTab(1)
            return
        }
        if (cfg.mode == TunnelMode.DNS_TUNNEL && cfg.dnsDomain.isBlank()) {
            toast("أدخل نطاق DNS Tunnel أولاً")
            switchTab(1)
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, TunnelVpnService::class.java).apply {
            action = TunnelVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, TunnelVpnService::class.java).apply {
            action = TunnelVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun showImportDialog() {
        val input = EditText(this).apply {
            hint = "الصق JSON هنا..."
            minLines = 5
            textDirection = View.TEXT_DIRECTION_LTR
        }
        AlertDialog.Builder(this)
            .setTitle("استيراد بروفايل JSON")
            .setView(input)
            .setPositiveButton("استيراد") { _, _ ->
                try {
                    val imported = configStore.importConfigJson(input.text.toString())
                    currentConfig = imported
                    profiles = configStore.upsertAndActivate(imported).toMutableList()
                    bindConfigToForm(imported)
                    refreshProfileDropdown()
                    updateHomeSummary(imported)
                    toast("تم استيراد: ${imported.profileName}")
                } catch (e: Exception) {
                    toast("JSON غير صالح: ${e.message}")
                }
            }
            .setNegativeButton("إلغاء", null)
            .show()
    }

    private fun runServerPingTest() {
        val cfg = configStore.getActiveConfig()
        val host = if (cfg.mode == TunnelMode.DNS_TUNNEL) cfg.effectiveDnsTarget() else cfg.serverHost.trim()
        if (host.isBlank()) {
            toast("يرجى ضبط عنوان السيرفر أولاً")
            return
        }
        binding.btnPingTest.isEnabled = false
        binding.tvLatency.text = "Ping: ..."

        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    val start = System.currentTimeMillis()
                    if (cfg.mode == TunnelMode.UDP_TUNNEL || cfg.mode == TunnelMode.DNS_TUNNEL) {
                        val addr = InetAddress.getByName(host)
                        DatagramSocket().use { ds ->
                            ds.soTimeout = 3000
                            val payload = byteArrayOf(0, 0, 0, 0, 0x05)
                            ds.send(DatagramPacket(payload, payload.size, addr, cfg.serverPort))
                        }
                        val ms = (System.currentTimeMillis() - start).coerceAtLeast(1L)
                        Pair(ms, "تم حل العنوان وإرسال حزمة UDP بنجاح ($ms ms)")
                    } else {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(host, cfg.serverPort), 5000)
                            if (cfg.mode.usesTls) {
                                TlsHelper.wrapWithTls(
                                    plainSocket = s,
                                    sniHost = cfg.effectiveSni(),
                                    port = cfg.serverPort,
                                    allowInsecure = cfg.allowInsecureTls,
                                    timeoutMs = 5000
                                ).close()
                            }
                        }
                        val ms = (System.currentTimeMillis() - start).coerceAtLeast(1L)
                        Pair(ms, "نجح اختبار ${cfg.mode.displayName} خلال $ms ms")
                    }
                } catch (e: Exception) {
                    Pair(-1L, "فشل الاختبار: ${e.message}")
                }
            }

            binding.btnPingTest.isEnabled = true
            if (result.first >= 0) {
                TunnelState.setLatency(result.first)
                TunnelState.log(LogLevel.OK, result.second)
            } else {
                TunnelState.setLatency(-1L)
                TunnelState.log(LogLevel.ERR, result.second)
            }
            toast(result.second)
        }
    }

    private fun openBatteryOptimization() {
        val pm = getSystemService(PowerManager::class.java)
        if (!pm.isIgnoringBatteryOptimizations(packageName)) {
            try {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } catch (_: Exception) {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        } else {
            toast("التطبيق مستثنى بالفعل من توفير الطاقة")
        }
    }

    private fun observeTunnelState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    TunnelState.snapshot.collect { snap ->
                        renderSnapshot(snap)
                    }
                }
                launch {
                    TunnelState.logs.collect { lines ->
                        binding.tvLogs.text = lines.joinToString("\n")
                        binding.scrollLogs.post {
                            binding.scrollLogs.fullScroll(View.FOCUS_DOWN)
                        }
                    }
                }
                launch {
                    while (isActive) {
                        val snap = TunnelState.snapshot.value
                        binding.tvDuration.text = TunnelState.formatDuration(snap.connectedSinceMs)
                        delay(1000L)
                    }
                }
            }
        }
    }

    private fun renderSnapshot(snap: com.freedomtunnel.app.core.TunnelSnapshot) {
        when (snap.status) {
            ConnectionStatus.DISCONNECTED -> {
                binding.btnConnectCircle.setBackgroundResource(R.drawable.bg_connect_idle)
                binding.tvConnectTitle.text = getString(R.string.btn_connect)
                binding.tvStateBadge.text = getString(R.string.status_disconnected)
                binding.tvStateBadge.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            }
            ConnectionStatus.CONNECTING -> {
                binding.btnConnectCircle.setBackgroundResource(R.drawable.bg_connect_connecting)
                binding.tvConnectTitle.text = "إلغاء"
                binding.tvStateBadge.text = getString(R.string.status_connecting)
                binding.tvStateBadge.setTextColor(ContextCompat.getColor(this, R.color.accent_amber))
            }
            ConnectionStatus.RECONNECTING -> {
                binding.btnConnectCircle.setBackgroundResource(R.drawable.bg_connect_connecting)
                binding.tvConnectTitle.text = "إيقاف"
                binding.tvStateBadge.text = getString(R.string.status_reconnecting)
                binding.tvStateBadge.setTextColor(ContextCompat.getColor(this, R.color.accent_amber))
            }
            ConnectionStatus.CONNECTED -> {
                binding.btnConnectCircle.setBackgroundResource(R.drawable.bg_connect_connected)
                binding.tvConnectTitle.text = getString(R.string.btn_disconnect)
                binding.tvStateBadge.text = getString(R.string.status_connected)
                binding.tvStateBadge.setTextColor(ContextCompat.getColor(this, R.color.accent_green))
            }
        }

        binding.tvStateDetail.text = snap.detail
        binding.tvAssignedIp.text = "VPN IP: ${snap.assignedIp}"
        binding.tvLatency.text = if (snap.latencyMs >= 0) "Ping: ${snap.latencyMs} ms" else "Ping: -- ms"
        binding.tvRxSpeed.text = "${TunnelState.formatBytes(snap.rxSpeedBps)}/s"
        binding.tvTxSpeed.text = "${TunnelState.formatBytes(snap.txSpeedBps)}/s"
        binding.tvRxTotal.text = "الإجمالي: ${TunnelState.formatBytes(snap.rxBytes)}"
        binding.tvTxTotal.text = "الإجمالي: ${TunnelState.formatBytes(snap.txBytes)}"
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
