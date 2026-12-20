package com.osint.scanner.data.api

import com.osint.scanner.data.models.LogResponse
import com.osint.scanner.data.models.ScanRequest
import com.osint.scanner.data.models.ScanResult
import okhttp3.MultipartBody
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Multipart
import retrofit2.http.POST
import retrofit2.http.Part
import retrofit2.http.Path
import retrofit2.http.Query

interface OsintApi {
    @POST("scan/{type}")
    suspend fun scan(
        @Path("type") type: String,
        @Body body: ScanRequest,
    ): ScanResult

    @Multipart
    @POST("scan/image")
    suspend fun scanImage(@Part file: MultipartBody.Part): ScanResult

    @GET("scan/types")
    suspend fun types(): Map<String, List<ScannerInfo>>

    @GET("logs")
    suspend fun logs(
        @Query("level") level: String = "INFO",
        @Query("limit") limit: Int = 200,
        @Query("since") since: String? = null,
    ): LogResponse
}

@kotlinx.serialization.Serializable
data class ScannerInfo(
    val name: String,
    val available: Boolean,
    val requires_keys: List<String> = emptyList(),
)
