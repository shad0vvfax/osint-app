package com.osint.scanner.data.local

import android.content.Context
import androidx.datastore.core.CorruptionException
import androidx.datastore.core.DataStore
import androidx.datastore.core.Serializer
import androidx.datastore.dataStore
import com.osint.scanner.data.models.AppSettings
import com.osint.scanner.data.models.HistoryList
import com.osint.scanner.data.models.StoredScanResults
import com.osint.scanner.data.models.WatchlistList
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import java.io.InputStream
import java.io.OutputStream

private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    prettyPrint = false
}

object HistorySerializer : Serializer<HistoryList> {
    override val defaultValue = HistoryList()
    override suspend fun readFrom(input: InputStream): HistoryList = try {
        json.decodeFromString(HistoryList.serializer(),
            input.readBytes().decodeToString().ifEmpty { "{}" })
    } catch (e: SerializationException) {
        throw CorruptionException("history.json corrupted", e)
    }
    override suspend fun writeTo(t: HistoryList, output: OutputStream) {
        output.write(json.encodeToString(HistoryList.serializer(), t).encodeToByteArray())
    }
}

object WatchlistSerializer : Serializer<WatchlistList> {
    override val defaultValue = WatchlistList()
    override suspend fun readFrom(input: InputStream): WatchlistList = try {
        json.decodeFromString(WatchlistList.serializer(),
            input.readBytes().decodeToString().ifEmpty { "{}" })
    } catch (e: SerializationException) {
        throw CorruptionException("watchlist.json corrupted", e)
    }
    override suspend fun writeTo(t: WatchlistList, output: OutputStream) {
        output.write(json.encodeToString(WatchlistList.serializer(), t).encodeToByteArray())
    }
}

object ScanResultsSerializer : Serializer<StoredScanResults> {
    override val defaultValue = StoredScanResults()
    override suspend fun readFrom(input: InputStream): StoredScanResults = try {
        json.decodeFromString(StoredScanResults.serializer(),
            input.readBytes().decodeToString().ifEmpty { "{}" })
    } catch (e: SerializationException) {
        throw CorruptionException("results.json corrupted", e)
    }
    override suspend fun writeTo(t: StoredScanResults, output: OutputStream) {
        output.write(json.encodeToString(StoredScanResults.serializer(), t).encodeToByteArray())
    }
}

object SettingsSerializer : Serializer<AppSettings> {
    override val defaultValue = AppSettings()
    override suspend fun readFrom(input: InputStream): AppSettings = try {
        json.decodeFromString(AppSettings.serializer(),
            input.readBytes().decodeToString().ifEmpty { "{}" })
    } catch (e: SerializationException) {
        throw CorruptionException("settings.json corrupted", e)
    }
    override suspend fun writeTo(t: AppSettings, output: OutputStream) {
        output.write(json.encodeToString(AppSettings.serializer(), t).encodeToByteArray())
    }
}

// File-backed, typed DataStores. Each Context extension is a lazy singleton.
val Context.historyDataStore: DataStore<HistoryList> by dataStore(
    fileName = "history.json",
    serializer = HistorySerializer,
)

val Context.watchlistDataStore: DataStore<WatchlistList> by dataStore(
    fileName = "watchlist.json",
    serializer = WatchlistSerializer,
)

val Context.scanResultsDataStore: DataStore<StoredScanResults> by dataStore(
    fileName = "results.json",
    serializer = ScanResultsSerializer,
)

val Context.settingsDataStore: DataStore<AppSettings> by dataStore(
    fileName = "settings.json",
    serializer = SettingsSerializer,
)
