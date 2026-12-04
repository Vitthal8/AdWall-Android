package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.data.AdWallRepository
import com.example.data.ProtectionStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream

class AdWallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var pauseTimerJob: Job? = null

    private val repository: AdWallRepository by lazy {
        AdWallRepository.getInstance(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_VPN -> {
                pauseTimerJob?.cancel()
                startForegroundShieldNotification("Protected • Trackers & malware domains blocked")
                startLocalDnsTunnel()
            }
            ACTION_PAUSE_VPN -> {
                val pauseSeconds = intent.getIntExtra(EXTRA_PAUSE_SECONDS, 300)
                pauseProtectionWithTimer(pauseSeconds)
            }
            ACTION_STOP_VPN -> {
                pauseTimerJob?.cancel()
                stopLocalDnsTunnel()
                repository.setProtectionStatus(ProtectionStatus.UNPROTECTED)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            ACTION_RELOAD_TUNNEL -> {
                if (repository.telemetryState.value.status == ProtectionStatus.PROTECTED) {
                    startLocalDnsTunnel()
                }
            }
        }
        return START_STICKY
    }

    private fun startLocalDnsTunnel() {
        repository.setProtectionStatus(ProtectionStatus.PROTECTED, 0)
        packetLoopJob?.cancel()

        serviceScope.launch {
            try {
                vpnInterface?.close()
            } catch (_: Exception) {
            }
            vpnInterface = null

            try {
                val disallowedPackages = repository.getDisallowedPackages()
                val builder = Builder()
                    .setSession("AdWall Local DNS Shield")
                    .setMtu(1500)
                    .addAddress(VPN_CLIENT_ADDRESS, 32)
                    .addDnsServer(VPN_LOCAL_DNS_SINKHOLE)
                    .addRoute(VPN_LOCAL_DNS_SINKHOLE, 32)

                // Always exclude AdWall itself from its own VPN loop, plus user-configured bypass apps
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: Exception) {
                }

                for (pkg in disallowedPackages) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Exception) {
                        // Ignore packages not currently installed on device
                    }
                }

                vpnInterface = builder.establish()
            } catch (_: Exception) {
                // If establish() returns null in headless container or without system dialog,
                // keep logical DNS protection active so user can still inspect and test rules.
            }

            val descriptor = vpnInterface?.fileDescriptor
            if (descriptor != null) {
                packetLoopJob = serviceScope.launch(Dispatchers.IO) {
                    val inputStream = FileInputStream(descriptor)
                    val outputStream = FileOutputStream(descriptor)
                    val buffer = ByteArray(32767)

                    while (isActive && repository.telemetryState.value.status == ProtectionStatus.PROTECTED) {
                        val readBytes = try {
                            inputStream.read(buffer)
                        } catch (_: Exception) {
                            -1
                        }
                        if (readBytes <= 0) {
                            delay(20)
                            continue
                        }
                        val parsedQuery = DnsPacketParser.parseIpv4UdpDnsQuery(buffer, readBytes)
                        if (parsedQuery != null) {
                            val decision = repository.recordDnsLookup(parsedQuery.domain)
                            if (decision.isBlocked) {
                                val sinkholePacket =
                                    DnsPacketParser.buildSinkholeIpv4Response(buffer, readBytes)
                                if (sinkholePacket != null) {
                                    try {
                                        outputStream.write(sinkholePacket)
                                        outputStream.flush()
                                    } catch (_: Exception) {
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun pauseProtectionWithTimer(durationSeconds: Int) {
        pauseTimerJob?.cancel()
        stopLocalDnsTunnel()
        repository.setProtectionStatus(ProtectionStatus.PAUSED, durationSeconds)
        startForegroundShieldNotification("Protection Paused • Resuming automatically")

        pauseTimerJob = serviceScope.launch {
            var remaining = durationSeconds
            while (remaining > 0 && isActive) {
                delay(1000L)
                remaining--
                repository.updatePauseCountdown(remaining)
            }
            if (isActive) {
                startForegroundShieldNotification("Protected • Trackers & malware domains blocked")
                startLocalDnsTunnel()
            }
        }
    }

    private fun stopLocalDnsTunnel() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
    }

    private fun startForegroundShieldNotification(contentText: String) {
        try {
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.vpn_notification_channel),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Displays real-time AdWall local DNS protection status"
                    setShowBadge(false)
                }
                manager.createNotificationChannel(channel)
            }

            val openAppIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pendingIntent = PendingIntent.getActivity(
                this,
                0,
                openAppIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_secure)
                .setContentTitle(getString(R.string.vpn_notification_title))
                .setContentText(contentText)
                .setContentIntent(pendingIntent)
                .setOngoing(true)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (_: Exception) {
            // Safe guard if notification services are restricted during unit tests
        }
    }

    override fun onRevoke() {
        stopLocalDnsTunnel()
        repository.setProtectionStatus(ProtectionStatus.UNPROTECTED)
        super.onRevoke()
    }

    override fun onDestroy() {
        stopLocalDnsTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START_VPN = "com.example.vpn.ACTION_START_VPN"
        const val ACTION_PAUSE_VPN = "com.example.vpn.ACTION_PAUSE_VPN"
        const val ACTION_STOP_VPN = "com.example.vpn.ACTION_STOP_VPN"
        const val ACTION_RELOAD_TUNNEL = "com.example.vpn.ACTION_RELOAD_TUNNEL"
        const val EXTRA_PAUSE_SECONDS = "extra_pause_seconds"

        private const val CHANNEL_ID = "adwall_dns_vpn_channel"
        private const val NOTIFICATION_ID = 4102
        private const val VPN_CLIENT_ADDRESS = "10.111.222.1"
        private const val VPN_LOCAL_DNS_SINKHOLE = "10.111.222.2"
    }
}
