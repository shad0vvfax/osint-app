package com.osint.scanner.data.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Standalone HTTP banner fetch used by the on-device network scan.
 *
 * Deliberately separate from the Retrofit client — this one must not
 * honor the user's baseUrl or bearer token (we're hitting LAN cameras,
 * not our backend) and must accept self-signed TLS (cameras do that).
 * It is NOT used for any trusted request.
 */
internal object OkHttpBanner {

    private val TRUST_ALL_TM = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private val CLIENT: OkHttpClient by lazy {
        val ctx = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(TRUST_ALL_TM), SecureRandom())
        }
        OkHttpClient.Builder()
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .followRedirects(false)
            .retryOnConnectionFailure(false)
            .sslSocketFactory(ctx.socketFactory, TRUST_ALL_TM)
            .hostnameVerifier { _, _ -> true }
            .build()
    }

    private val TITLE_RE = Regex("""<title[^>]*>([^<]{1,200})</title>""", RegexOption.IGNORE_CASE)

    suspend fun fetch(
        scheme: String, host: String, port: Int, timeoutMs: Int,
    ): Map<String, String?>? = withContext(Dispatchers.IO) {
        val url = "$scheme://$host:$port/"
        runCatching {
            val req = Request.Builder().url(url)
                .header("User-Agent", "osint-scanner/android (+security-research)")
                .get().build()
            CLIENT.newCall(req).execute().use { r ->
                val ctype = r.header("content-type") ?: ""
                val bodyText = if ("text" in ctype) r.body?.let { b ->
                    val buf = ByteArray(4096)
                    val n = b.byteStream().read(buf)
                    if (n > 0) String(buf, 0, n, Charsets.UTF_8) else null
                } else null
                val title = bodyText?.let { TITLE_RE.find(it)?.groupValues?.get(1)?.trim() }
                mapOf(
                    "status" to r.code.toString(),
                    "server" to r.header("server"),
                    "www_authenticate" to r.header("www-authenticate"),
                    "title" to title,
                    "url" to url,
                )
            }
        }.getOrNull()
    }
}
