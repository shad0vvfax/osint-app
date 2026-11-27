package com.osint.scanner.data.api

import com.osint.scanner.data.repository.SettingsRepository
import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.Response
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Rewrites each outgoing request's scheme/host/port/base path and injects
 * the current bearer token, reading both from the user's saved settings on
 * every request. Retrofit stays built against a placeholder base URL, so
 * host and token changes take effect without recreating the client.
 *
 * `runBlocking` is safe here: interceptors already run on OkHttp's dispatcher
 * threads and the DataStore read is a single-value flow emission.
 */
@Singleton
class DynamicBaseUrlInterceptor @Inject constructor(
    private val settings: SettingsRepository,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val current = runBlocking { settings.current() }
        val base = current.apiBaseUrl.toHttpUrlOrNull()
            ?: return chain.proceed(chain.request()) // let the placeholder URL fail loudly

        val original = chain.request()
        val endpointPath = original.url.encodedPath.trimStart('/')

        val newUrl = base.newBuilder()
            .addPathSegments(endpointPath)
            .query(original.url.encodedQuery)
            .build()

        val rewritten = original.newBuilder()
            .url(newUrl)
            .apply {
                if (current.apiToken.isNotBlank()) {
                    header("Authorization", "Bearer ${current.apiToken}")
                }
            }
            .build()

        return chain.proceed(rewritten)
    }
}
