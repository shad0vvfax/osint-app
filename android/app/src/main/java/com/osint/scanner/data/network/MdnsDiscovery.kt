package com.osint.scanner.data.network

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address
import kotlin.coroutines.resume

/**
 * One scan-range-filtered record from an mDNS browse.
 *
 * `addresses` is a list rather than a single value because a service
 * can resolve to more than one IPv4 (multi-homed device). `vendor` is
 * filled in after the fact by `classify`.
 */
internal data class MdnsRecord(
    val serviceType: String,
    val name: String,
    val host: String?,
    val port: Int?,
    val addresses: List<String>,
    val vendor: String? = null,
)

/**
 * On-device mDNS browse, same service-type coverage as the backend's
 * `mdns_scanner.py`. Picks up cloud-only cameras (Ring, Wyze, Eufy,
 * Nest, HomeKit) that keep every TCP port closed on the LAN but still
 * announce themselves over multicast.
 *
 * mDNS is link-local. On Android that means the phone's current WiFi;
 * cellular-only connections return nothing. We acquire a WifiManager
 * MulticastLock around the browse so the kernel actually delivers the
 * UDP packets to us (most Android devices drop them otherwise).
 */
internal class MdnsDiscovery(private val context: Context) {
    companion object {
        private const val TAG = "MdnsDiscovery"
        private const val BROWSE_DURATION_MS = 4_000L
        private const val RESOLVE_TIMEOUT_MS = 2_500L

        // Mirror of CAMERA_SERVICE_TYPES in the backend. Android's
        // NsdManager wants the trailing ".local." stripped.
        val SERVICE_TYPES: List<String> = listOf(
            "_hap._tcp",         // HomeKit (Ring, Arlo, iOS HomeKit cams)
            "_rtsp._tcp",        // generic RTSP
            "_onvif._tcp",       // ONVIF
            "_http._tcp",        // web admin panels
            "_https._tcp",
            "_axis-video._tcp",
            "_dahua._tcp",
            "_hikvision._tcp",
            "_eufy._tcp",
            "_wyze._tcp",
            "_wze._tcp",
            "_googlecast._tcp",
            "_nest-cam._tcp",
            "_ubnt._tcp",
            "_amzn-wplay._tcp",
        )

        private val VENDOR_HINTS: List<Pair<Regex, String>> = listOf(
            Regex("\\bring[-_. ]|ringcam|ring\\.com",       RegexOption.IGNORE_CASE) to "Ring",
            Regex("\\bwyze",                                 RegexOption.IGNORE_CASE) to "Wyze",
            Regex("\\beufy|homebase|\\banker\\b",           RegexOption.IGNORE_CASE) to "Eufy",
            Regex("\\barlo",                                 RegexOption.IGNORE_CASE) to "Arlo",
            Regex("nest[-_ ]?cam|nest[-_ ]?doorbell",        RegexOption.IGNORE_CASE) to "Nest",
            Regex("hikvision|ds-\\d{4}",                     RegexOption.IGNORE_CASE) to "Hikvision",
            Regex("\\bdahua\\b",                             RegexOption.IGNORE_CASE) to "Dahua",
            Regex("axis|_axis-video",                        RegexOption.IGNORE_CASE) to "Axis",
            Regex("reolink",                                 RegexOption.IGNORE_CASE) to "Reolink",
            Regex("foscam",                                  RegexOption.IGNORE_CASE) to "Foscam",
            Regex("amcrest",                                 RegexOption.IGNORE_CASE) to "Amcrest",
            Regex("ubiquiti|unifi|protect|ubnt",             RegexOption.IGNORE_CASE) to "Ubiquiti UniFi",
            Regex("vivotek",                                 RegexOption.IGNORE_CASE) to "Vivotek",
            Regex("mobotix",                                 RegexOption.IGNORE_CASE) to "Mobotix",
            Regex("ipcam|ip ?camera|netcam|webcam",          RegexOption.IGNORE_CASE) to "generic IP camera",
        )

        fun classify(rec: MdnsRecord): String? {
            val blob = listOfNotNull(rec.serviceType, rec.name, rec.host).joinToString(" ")
            for ((pat, label) in VENDOR_HINTS)
                if (pat.containsMatchIn(blob)) return label
            return null
        }
    }

    suspend fun browse(): List<MdnsRecord> {
        val nsd = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
            ?: return emptyList()
        val wifi = context.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lock = wifi?.createMulticastLock("osint-scanner-mdns")?.apply {
            setReferenceCounted(false); acquire()
        }
        val serializeResolve = Mutex()   // NsdManager.resolveService is one-at-a-time pre-R
        val channel = Channel<NsdServiceInfo>(Channel.UNLIMITED)
        val listeners = mutableListOf<Pair<String, NsdManager.DiscoveryListener>>()

        try {
            for (st in SERVICE_TYPES) {
                val listener = object : NsdManager.DiscoveryListener {
                    override fun onDiscoveryStarted(serviceType: String) {}
                    override fun onDiscoveryStopped(serviceType: String) {}
                    override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                        Log.d(TAG, "startDiscovery failed $serviceType: $errorCode")
                    }
                    override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
                    override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                        channel.trySend(serviceInfo)
                    }
                    override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
                }
                runCatching {
                    nsd.discoverServices(st, NsdManager.PROTOCOL_DNS_SD, listener)
                    listeners.add(st to listener)
                }
            }

            val seen = mutableSetOf<String>()
            val records = mutableListOf<MdnsRecord>()
            withTimeoutOrNull(BROWSE_DURATION_MS) {
                while (true) {
                    val info = channel.receive()
                    val key = "${info.serviceType}|${info.serviceName}"
                    if (!seen.add(key)) continue
                    val resolved = serializeResolve.withLock {
                        withTimeoutOrNull(RESOLVE_TIMEOUT_MS) { resolve(nsd, info) }
                    } ?: continue
                    records.add(resolved)
                }
            }
            // Drain anything still queued at timeout, resolve a few more.
            while (true) {
                val info = channel.tryReceive().getOrNull() ?: break
                val key = "${info.serviceType}|${info.serviceName}"
                if (!seen.add(key)) continue
                val resolved = withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
                    serializeResolve.withLock { resolve(nsd, info) }
                } ?: continue
                records.add(resolved)
            }
            return records
        } finally {
            for ((_, l) in listeners) runCatching { nsd.stopServiceDiscovery(l) }
            lock?.runCatching { release() }
        }
    }

    private suspend fun resolve(nsd: NsdManager, info: NsdServiceInfo): MdnsRecord? =
        suspendCancellableCoroutine { cont ->
            val listener = object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    if (cont.isActive) cont.resume(null)
                }
                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    val ips = buildList {
                        // API 34+: hostAddresses; older: single host.
                        if (Build.VERSION.SDK_INT >= 34) {
                            @Suppress("NewApi")
                            serviceInfo.hostAddresses.forEach {
                                (it as? Inet4Address)?.hostAddress?.let { s -> add(s) }
                            }
                        } else {
                            @Suppress("DEPRECATION")
                            (serviceInfo.host as? Inet4Address)?.hostAddress?.let(::add)
                        }
                    }
                    val rec = MdnsRecord(
                        serviceType = (info.serviceType ?: "").trimEnd('.'),
                        name = info.serviceName ?: "",
                        host = runCatching { serviceInfo.host?.hostName }.getOrNull(),
                        port = serviceInfo.port.takeIf { it > 0 },
                        addresses = ips,
                    )
                    if (cont.isActive) cont.resume(rec)
                }
            }
            runCatching { nsd.resolveService(info, listener) }
                .onFailure { if (cont.isActive) cont.resume(null) }
        }
}
