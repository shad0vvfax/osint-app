package com.osint.scanner.data.network

import android.content.Context
import com.osint.scanner.data.models.Hit
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.models.ScanStatus
import com.osint.scanner.data.models.Severity
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.inject.Inject
import javax.inject.Singleton

/**
 * On-device port + camera fingerprint sweep. Mirrors the backend's
 * `network_scanner.py` so a ScanResult produced here renders in the app
 * exactly like one from `/scan/network` — same shape, same Hit
 * categories, same severity rules.
 *
 * Runs against whichever network the PHONE is on, not the backend's.
 * That's the whole point of the on-device toggle: scan the coffee-shop
 * WiFi you're sitting on, even when the backend is a Pi at home.
 */
@Singleton
class LocalNetworkScanner @Inject constructor(
    @ApplicationContext private val context: Context,
) {
    companion object {
        // Keep in lockstep with backend _ALL_PORTS.
        private val CAMERA_PORTS = intArrayOf(
            80, 81, 443, 554, 1935, 8000, 8080, 8081, 8443,
            8554, 8888, 8899, 9000, 9090, 37777, 34567,
        )
        private val NOISE_PORTS = intArrayOf(
            22, 23, 21, 25, 110, 143, 139, 445, 3389, 5555,
            5900, 7547, 8009, 8880, 9100, 32400,
        )
        val ALL_PORTS: IntArray = (CAMERA_PORTS.toSet() + NOISE_PORTS.toSet())
            .sorted().toIntArray()

        private val HTTP_PORTS   = setOf(80, 81, 8000, 8080, 8081, 8888, 8899,
                                         9000, 9090, 7547, 32400)
        private val HTTPS_PORTS  = setOf(443, 8443)
        private val RTSP_PORTS   = setOf(554, 8554)

        /** Ports where the server sends bytes on connect — passive banner grab. */
        private val PASSIVE_BANNER_PORTS = setOf(21, 22, 23, 25, 110, 143, 5900)

        private val SERVICE_LABEL = mapOf(
            21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp",
            80 to "http", 81 to "http-alt", 110 to "pop3", 139 to "netbios",
            143 to "imap", 443 to "https", 445 to "smb",
            554 to "rtsp", 1935 to "rtmp",
            3389 to "rdp", 5555 to "adb", 5900 to "vnc",
            7547 to "cwmp", 8000 to "http", 8009 to "ajp13",
            8080 to "http", 8081 to "http", 8443 to "https", 8554 to "rtsp",
            8880 to "http", 8888 to "http", 8899 to "http",
            9000 to "http", 9090 to "http", 9100 to "jetdirect",
            32400 to "plex",
            34567 to "xmeye", 37777 to "dahua",
        )

        // Same vendor regex set as the backend. Matched case-insensitively.
        private val VENDOR_PATTERNS = listOf(
            Regex("hikvision|dnvrs-webs|app-webs",       RegexOption.IGNORE_CASE) to "Hikvision",
            Regex("dahua|dh_sfu|webs\\b|dvr web",        RegexOption.IGNORE_CASE) to "Dahua",
            Regex("axis\\b|axis communications|boa/",    RegexOption.IGNORE_CASE) to "Axis",
            Regex("foscam",                               RegexOption.IGNORE_CASE) to "Foscam",
            Regex("amcrest",                              RegexOption.IGNORE_CASE) to "Amcrest",
            Regex("ubnt|ubiquiti|airos|airvision",       RegexOption.IGNORE_CASE) to "Ubiquiti",
            Regex("d-?link|dlink|\\bDIR-\\d",            RegexOption.IGNORE_CASE) to "D-Link",
            Regex("vivotek",                              RegexOption.IGNORE_CASE) to "Vivotek",
            Regex("mobotix",                              RegexOption.IGNORE_CASE) to "Mobotix",
            Regex("reolink",                              RegexOption.IGNORE_CASE) to "Reolink",
            Regex("xiongmai|xmeye|netsurveillance",      RegexOption.IGNORE_CASE) to "Xiongmai / XMEye",
            Regex("geovision|gv-",                        RegexOption.IGNORE_CASE) to "GeoVision",
            Regex("\\bipcam|\\bnetcam|ip ?camera|webcam", RegexOption.IGNORE_CASE) to "generic IP camera",
        )

        private val RTSP_PATHS_BY_VENDOR = mapOf(
            "Hikvision" to listOf(
                "/Streaming/Channels/101", "/Streaming/Channels/102",
                "/h264/ch1/main/av_stream", "/h264/ch1/sub/av_stream",
                "/ISAPI/Streaming/channels/101",
            ),
            "Dahua" to listOf(
                "/cam/realmonitor?channel=1&subtype=0",
                "/cam/realmonitor?channel=1&subtype=1",
                "/live",
            ),
            "Amcrest" to listOf(
                "/cam/realmonitor?channel=1&subtype=0",
                "/cam/realmonitor?channel=1&subtype=1",
            ),
            "Axis" to listOf(
                "/axis-media/media.amp",
                "/axis-media/media.amp?videocodec=h264",
            ),
            "Foscam" to listOf("/videoMain", "/videoSub"),
            "Reolink" to listOf("/h264Preview_01_main", "/h264Preview_01_sub"),
            "Ubiquiti" to listOf("/s0", "/s1"),
            "Vivotek" to listOf("/live.sdp", "/live1.sdp", "/live2.sdp"),
            "Mobotix" to listOf("/mobotix.mjpeg"),
            "Xiongmai / XMEye" to listOf(
                "/user=admin&password=&channel=1&stream=0.sdp",
                "/11", "/12",
            ),
            "GeoVision" to listOf("/CH001.sdp"),
        )
        private val GENERIC_RTSP_PATHS = listOf(
            "/", "/live", "/live/main", "/live/sub", "/live.sdp",
            "/stream1", "/stream2", "/videoMain", "/0", "/1", "/11",
            "/Streaming/Channels/101",
            "/cam/realmonitor?channel=1&subtype=0",
            "/axis-media/media.amp",
            "/h264Preview_01_main",
        )

        private const val TCP_TIMEOUT_MS = 1_200
        private const val RTSP_TIMEOUT_MS = 3_000
        private const val HTTP_TIMEOUT_MS = 5_000
        private const val MAX_HOSTS = 256
        private const val TCP_CONCURRENCY = 128
    }

    /**
     * Main entry point for the on-device Network scan. TCP sweep +
     * HTTP / RTSP banner grabs + vendor fingerprinting + mDNS browse
     * for cloud-only consumer cameras — all from the phone, since
     * mDNS and LAN probes only work from a host that's on the target
     * L2 broadcast domain.
     *
     * [allowPublic]: off by default. Flip it on only for ranges you
     * have permission to scan (your own network while you're away, a
     * server you own, a bug-bounty scope). Unauthorized port-scanning
     * the public internet is unlawful almost everywhere.
     */
    suspend fun scan(target: String, allowPublic: Boolean = false): ScanResult {
        val started = nowIso()
        val net = parseCidr(target.trim())
            ?: return errorResult(target, started,
                "input", "Invalid target",
                "Expected an IP (192.168.1.5) or CIDR (192.168.1.0/24).")

        if (!net.isPrivate() && !allowPublic) {
            return errorResult(target, started,
                "policy", "Refused: target is not on a private network",
                "${net.cidrString()} includes public address space. Turn on " +
                "\"Allow public ranges\" in the scan screen only for targets " +
                "you have permission to scan.")
        }

        val hosts = net.hosts().toList()
        if (hosts.size > MAX_HOSTS) {
            return errorResult(target, started,
                "input", "Range too large",
                "${hosts.size} hosts > $MAX_HOSTS. Use a smaller CIDR (e.g. /24).")
        }

        val sem = Semaphore(TCP_CONCURRENCY)
        val mdnsRecords = MdnsDiscovery(context).browse()
        val findings: List<HostFinding> = coroutineScope {
            hosts.map { host -> async(Dispatchers.IO) { scanHost(host, sem) } }
                .awaitAll()
                .filterNotNull()
        }

        val byIp: MutableMap<String, HostFinding> = findings.associateBy { it.host }.toMutableMap()
        val targetSet = hosts.toSet()
        val cameraMdns: MutableList<MdnsRecord> = mutableListOf()
        val mdnsOnly: MutableList<MdnsRecord> = mutableListOf()

        for (rec in mdnsRecords) {
            if (rec.addresses.none { it in targetSet }) continue
            val vendor = MdnsDiscovery.classify(rec) ?: continue
            cameraMdns.add(rec.copy(vendor = vendor))
            var matched = false
            for (ip in rec.addresses) {
                val f = byIp[ip]
                if (f != null) {
                    byIp[ip] = f.copy(
                        isCamera = true,
                        vendor = f.vendor ?: vendor,
                    )
                    matched = true
                }
            }
            if (!matched) mdnsOnly.add(rec.copy(vendor = vendor))
        }

        val responsive = byIp.values.toList()
        val cameras = responsive.filter { it.isCamera }
        val totalCams = cameras.size + mdnsOnly.size

        val summary = Hit(
            source = "network", category = "summary",
            title = "Scanned ${hosts.size} host(s): ${responsive.size} responsive, " +
                    "$totalCams likely camera(s) [on-device]",
            status = ScanStatus.found,
            severity = if (totalCams > 0) Severity.high else Severity.info,
            summary = "CIDR ${net.cidrString()} — ports: ${ALL_PORTS.joinToString(", ")}" +
                      if (cameraMdns.isNotEmpty())
                          "; mDNS: ${cameraMdns.size} camera record(s)"
                      else "",
        )
        val hits = mutableListOf(summary)
        for (f in responsive.sortedBy { it.host.hostSortKey() }) {
            hits.add(summarizeHost(f))
            if (f.isCamera) hits.add(cameraHit(f))
        }
        for (rec in mdnsOnly) hits.add(mdnsCameraHit(rec))

        val finished = nowIso()
        return ScanResult(
            target = target, scan_type = "network",
            started_at = started, finished_at = finished,
            duration_ms = 0, hits = hits, errors = emptyList(),
        )
    }

    // ----------------------- per-host scan -----------------------------

    private data class HostFinding(
        val host: String,
        val openPorts: List<Int>,
        val fingerprints: Map<Int, Map<String, String?>>,
        val vendor: String?,
        val isCamera: Boolean,
        val rtspStreams: Map<Int, RtspStream>,
    )

    private data class RtspStream(
        val path: String, val status: Int, val authRequired: Boolean, val url: String,
    )

    private suspend fun scanHost(host: String, sem: Semaphore): HostFinding? {
        val open = coroutineScope {
            ALL_PORTS.map { port ->
                async(Dispatchers.IO) {
                    sem.withPermit { if (tcpProbe(host, port)) port else null }
                }
            }.awaitAll().filterNotNull().sorted()
        }
        if (open.isEmpty()) return null

        val fps = mutableMapOf<Int, Map<String, String?>>()
        coroutineScope {
            val jobs = open.map { port ->
                async(Dispatchers.IO) {
                    val fp: Map<String, String?>? = when (port) {
                        in HTTP_PORTS  -> httpBanner("http", host, port)
                        in HTTPS_PORTS -> httpBanner("https", host, port)
                        in RTSP_PORTS  -> rtspBanner(host, port)
                        in PASSIVE_BANNER_PORTS -> passiveBanner(host, port)
                        else -> null
                    }
                    port to fp
                }
            }
            jobs.awaitAll().forEach { (port, fp) -> if (fp != null) fps[port] = fp }
        }

        val blob = buildString {
            fps.values.forEach { fp ->
                append(fp["server"] ?: ""); append(' ')
                append(fp["title"] ?: ""); append(' ')
                append(fp["www_authenticate"] ?: ""); append(' ')
                append(fp["banner"] ?: ""); append(' ')
            }
        }
        val vendor = vendorMatch(blob)
        val hasRtsp = open.any { it in RTSP_PORTS }
        val hasCameraPort = open.any { it in intArrayOf(37777, 34567, 8899) }
        val isCamera = vendor != null || hasRtsp || hasCameraPort

        val streams = mutableMapOf<Int, RtspStream>()
        if (isCamera) {
            for (p in open.filter { it in RTSP_PORTS }) {
                discoverRtspPath(host, p, vendor)?.let { streams[p] = it }
            }
        }

        return HostFinding(host, open, fps, vendor, isCamera, streams)
    }

    private suspend fun tcpProbe(host: String, port: Int): Boolean = withContext(Dispatchers.IO) {
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), TCP_TIMEOUT_MS)
            }
            true
        } catch (_: Throwable) { false }
    }

    private suspend fun httpBanner(scheme: String, host: String, port: Int): Map<String, String?>? =
        OkHttpBanner.fetch(scheme, host, port, HTTP_TIMEOUT_MS)

    /**
     * Passive banner grab: connect, read a few bytes, keep the first
     * printable line. For ports where the server speaks first (SSH /
     * FTP / SMTP / POP3 / IMAP / Telnet / VNC). Reveals software
     * versions that show up in CVE feeds.
     */
    private suspend fun passiveBanner(host: String, port: Int): Map<String, String?>? =
        withContext(Dispatchers.IO) {
            runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), RTSP_TIMEOUT_MS)
                    s.soTimeout = RTSP_TIMEOUT_MS
                    val buf = ByteArray(1024)
                    val n = s.getInputStream().read(buf).coerceAtLeast(0)
                    if (n == 0) return@use null
                    val text = String(buf, 0, n, Charsets.ISO_8859_1).trim()
                    val firstLine = text.lineSequence().firstOrNull { line ->
                        line.isNotEmpty() && line.all { it == '\t' || it.code >= 32 }
                    } ?: return@use null
                    mapOf(
                        "banner" to firstLine.take(200),
                        "server" to null,
                    )
                }
            }.getOrNull()
        }

    private suspend fun rtspBanner(host: String, port: Int): Map<String, String?>? =
        withContext(Dispatchers.IO) {
            runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), RTSP_TIMEOUT_MS)
                    s.soTimeout = RTSP_TIMEOUT_MS
                    val req = "OPTIONS rtsp://$host:$port/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"
                    s.getOutputStream().apply { write(req.toByteArray()); flush() }
                    val data = ByteArray(2048)
                    val n = withTimeoutOrNull(RTSP_TIMEOUT_MS.toLong()) {
                        s.getInputStream().read(data)
                    } ?: 0
                    val text = String(data, 0, n.coerceAtLeast(0), Charsets.ISO_8859_1)
                    val headers = text.lines()
                        .mapNotNull {
                            val idx = it.indexOf(':'); if (idx < 0) null
                            else it.substring(0, idx).trim().lowercase() to
                                    it.substring(idx + 1).trim()
                        }.toMap()
                    mapOf(
                        "banner" to text.lineSequence().firstOrNull(),
                        "server" to headers["server"],
                        "public" to headers["public"],
                    )
                }
            }.getOrNull()
        }

    private suspend fun discoverRtspPath(
        host: String, port: Int, vendor: String?,
    ): RtspStream? {
        val candidates = linkedSetOf<String>().apply {
            vendor?.let { RTSP_PATHS_BY_VENDOR[it]?.let(::addAll) }
            addAll(GENERIC_RTSP_PATHS)
        }
        for (path in candidates) {
            val status = rtspDescribe(host, port, path) ?: continue
            if (status == 200 || status == 401) {
                return RtspStream(
                    path, status,
                    authRequired = status == 401,
                    url = "rtsp://$host:$port$path",
                )
            }
        }
        return null
    }

    private suspend fun rtspDescribe(host: String, port: Int, path: String): Int? =
        withContext(Dispatchers.IO) {
            runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), RTSP_TIMEOUT_MS)
                    s.soTimeout = RTSP_TIMEOUT_MS
                    val req = "DESCRIBE rtsp://$host:$port$path RTSP/1.0\r\n" +
                              "CSeq: 2\r\nAccept: application/sdp\r\n\r\n"
                    s.getOutputStream().apply { write(req.toByteArray()); flush() }
                    val data = ByteArray(1024)
                    val n = s.getInputStream().read(data)
                    if (n <= 0) return@use null
                    val first = String(data, 0, n, Charsets.ISO_8859_1).lineSequence().first()
                    Regex("""^RTSP/1\.\d (\d{3})""").find(first)?.groupValues?.get(1)?.toInt()
                }
            }.getOrNull()
        }

    // ------------------------- hit builders -----------------------------

    private fun summarizeHost(f: HostFinding): Hit {
        val portStr = f.openPorts.joinToString(", ") {
            val label = SERVICE_LABEL[it]
            if (label != null) "$it/$label" else it.toString()
        }
        val bannerLines = buildList {
            for (port in f.openPorts) {
                val fp = f.fingerprints[port] ?: continue
                val banner = fp["banner"]
                val server = fp["server"]
                when {
                    banner != null -> add("$port: $banner")
                    server != null -> add("$port: Server: $server")
                }
            }
        }
        val summary = if (bannerLines.isEmpty()) portStr
                      else portStr + "\n" + bannerLines.joinToString("\n")
        return Hit(
            source = "network", category = "host",
            title = "${f.host} — ${f.openPorts.size} open port(s)",
            status = ScanStatus.found, severity = Severity.info,
            summary = summary,
        )
    }

    private fun cameraHit(f: HostFinding): Hit {
        val vendor = f.vendor ?: "unidentified camera/DVR"
        val url: String? = run {
            f.openPorts.firstOrNull { it in HTTPS_PORTS }?.let { return@run "https://${f.host}:$it/" }
            f.openPorts.firstOrNull { it in HTTP_PORTS }?.let  { return@run "http://${f.host}:$it/"  }
            f.rtspStreams.values.firstOrNull()?.url
                ?: f.openPorts.firstOrNull { it in RTSP_PORTS }?.let { "rtsp://${f.host}:$it/" }
        }
        val bits = mutableListOf(vendor)
        for ((_, stream) in f.rtspStreams) {
            val tag = if (stream.authRequired) " (auth required)" else ""
            bits.add("stream: ${stream.url}$tag")
        }
        if (f.openPorts.any { it in RTSP_PORTS } && f.rtspStreams.isEmpty())
            bits.add("RTSP open (no known stream path answered)")
        return Hit(
            source = "network", category = "camera",
            title = "Likely camera at ${f.host}",
            url = url,
            status = ScanStatus.found, severity = Severity.high,
            summary = bits.joinToString(" — "),
        )
    }

    private fun mdnsCameraHit(rec: MdnsRecord): Hit {
        val ip = rec.addresses.firstOrNull() ?: "?"
        return Hit(
            source = "network", category = "camera",
            title = "Likely camera at $ip (mDNS)",
            url = null,
            status = ScanStatus.found, severity = Severity.medium,
            summary = "${rec.vendor ?: "camera"} — advertised as '${rec.name}' " +
                      "via ${rec.serviceType}; no open TCP ports (cloud-only device)",
        )
    }

    // ------------------------ helpers -----------------------------------

    private fun errorResult(
        target: String, started: String,
        category: String, title: String, summary: String,
    ) = ScanResult(
        target = target, scan_type = "network",
        started_at = started, finished_at = nowIso(),
        duration_ms = 0,
        hits = listOf(Hit(
            source = "network", category = category,
            title = title,
            status = ScanStatus.error, severity = Severity.info,
            summary = summary,
        )),
        errors = listOf(summary),
    )

    private fun vendorMatch(blob: String): String? {
        if (blob.isBlank()) return null
        for ((pat, label) in VENDOR_PATTERNS)
            if (pat.containsMatchIn(blob)) return label
        return null
    }
}

// Natural-sort IPv4 addresses so "192.168.0.9" < "192.168.0.10".
private fun String.hostSortKey(): Long {
    val parts = split('.').mapNotNull { it.toIntOrNull() }
    if (parts.size != 4) return Long.MAX_VALUE
    var v = 0L; for (p in parts) v = (v shl 8) or p.toLong()
    return v
}

private fun nowIso(): String {
    val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
    fmt.timeZone = TimeZone.getTimeZone("UTC")
    return fmt.format(Date())
}
