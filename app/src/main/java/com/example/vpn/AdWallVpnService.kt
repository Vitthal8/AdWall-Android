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
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class AdWallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var pauseTimerJob: Job? = null
    private val tunWriteLock = Any()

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
        packetLoopJob?.cancel()

        serviceScope.launch {
            try {
                vpnInterface?.close()
            } catch (_: Exception) {
            }
            vpnInterface = null

            // Ensure latest custom rules and packs are loaded in memory before intercepting packets
            repository.syncRuleMatcher()

            val establishedPfd = try {
                val disallowedPackages = repository.getDisallowedPackages()
                val builder = Builder()
                    .setSession("AdWall Local DNS Shield")
                    .setMtu(1500)
                    .addAddress(VPN_CLIENT_ADDRESS, 32)
                    // Intercept virtual sinkhole DNS plus standard public DNS resolvers used by apps/browsers
                    .addDnsServer(VPN_LOCAL_DNS_SINKHOLE)
                    .addDnsServer(UPSTREAM_DNS_PRIMARY)
                    .addDnsServer(UPSTREAM_DNS_SECONDARY)
                    .addRoute(VPN_LOCAL_DNS_SINKHOLE, 32)
                    .addRoute(UPSTREAM_DNS_PRIMARY, 32)
                    .addRoute(UPSTREAM_DNS_SECONDARY, 32)
                    .addRoute("9.9.9.9", 32)
                    .addRoute("8.8.4.4", 32)

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                // Always exclude AdWall itself from its own VPN loop, plus user-configured bypass apps
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: Exception) {
                }

                for (pkg in disallowedPackages) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: Exception) {
                    }
                }

                builder.establish()
            } catch (_: Exception) {
                null
            }

            vpnInterface = establishedPfd
            repository.setProtectionStatus(ProtectionStatus.PROTECTED, 0)

            val descriptor = establishedPfd?.fileDescriptor ?: return@launch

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
                        delay(5)
                        continue
                    }

                    val packetCopy = buffer.copyOf(readBytes)
                    val parsedQuery = DnsPacketParser.parseIpv4UdpDnsQuery(packetCopy, readBytes)
                        ?: continue

                    // Handle each DNS query concurrently so upstream network lookups never stall the TUN loop
                    launch(Dispatchers.IO) {
                        val startTime = System.currentTimeMillis()
                        val decision = repository.evaluateDomainOnly(parsedQuery.domain)

                        if (decision.isBlocked) {
                            val sinkholePacket =
                                DnsPacketParser.buildSinkholeIpv4Response(packetCopy, readBytes)
                            if (sinkholePacket != null) {
                                synchronized(tunWriteLock) {
                                    try {
                                        outputStream.write(sinkholePacket)
                                        outputStream.flush()
                                    } catch (_: Exception) {
                                    }
                                }
                            }
                            repository.logResolvedPacket(decision, latencyMs = 1)
                        } else {
                            // Forward allowed DNS query to real upstream DNS resolver using a VPN-protected socket
                            val rawDnsQuery = DnsPacketParser.extractDnsPayload(packetCopy, parsedQuery)
                            val upstreamResponse = forwardDnsQueryToUpstream(rawDnsQuery)
                            val elapsed = (System.currentTimeMillis() - startTime).toInt().coerceAtLeast(2)

                            if (upstreamResponse != null) {
                                val wrappedPacket = DnsPacketParser.buildUpstreamIpv4Response(
                                    requestPacket = packetCopy,
                                    ipHeaderLength = parsedQuery.ipHeaderLength,
                                    dnsResponsePayload = upstreamResponse,
                                    dnsResponseLength = upstreamResponse.size
                                )
                                synchronized(tunWriteLock) {
                                    try {
                                        outputStream.write(wrappedPacket)
                                        outputStream.flush()
                                    } catch (_: Exception) {
                                    }
                                }
                            }
                            repository.logResolvedPacket(decision, latencyMs = elapsed)
                        }
                    }
                }
            }
        }
    }

    /**
     * Forwards an allowed DNS query payload to upstream DNS (1.1.1.1 with fallback to 8.8.8.8)
     * over a DatagramSocket protected by VpnService.protect(socket) so it bypasses the VPN tunnel.
     */
    private fun forwardDnsQueryToUpstream(dnsQueryPayload: ByteArray): ByteArray? {
        val upstreams = listOf(UPSTREAM_DNS_PRIMARY, UPSTREAM_DNS_SECONDARY)
        for (serverIp in upstreams) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                // Critical: protect socket so upstream DNS packet goes out over physical Wi-Fi/Cellular
                protect(socket)
                socket.soTimeout = 2500

                val serverAddr = InetAddress.getByName(serverIp)
                val outPacket = DatagramPacket(dnsQueryPayload, dnsQueryPayload.size, serverAddr, 53)
                socket.send(outPacket)

                val respBuf = ByteArray(4096)
                val inPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(inPacket)

                if (inPacket.length > 0) {
                    return respBuf.copyOf(inPacket.length)
                }
            } catch (_: Exception) {
                // Try secondary upstream resolver
            } finally {
                try {
                    socket?.close()
                } catch (_: Exception) {
                }
            }
        }
        return null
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
        private const val UPSTREAM_DNS_PRIMARY = "1.1.1.1"
        private const val UPSTREAM_DNS_SECONDARY = "8.8.8.8"
    }
}
