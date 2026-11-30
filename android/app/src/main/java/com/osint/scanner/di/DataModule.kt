package com.osint.scanner.di

import android.content.Context
import androidx.datastore.core.DataStore
import com.osint.scanner.data.local.historyDataStore
import com.osint.scanner.data.local.scanResultsDataStore
import com.osint.scanner.data.local.settingsDataStore
import com.osint.scanner.data.local.watchlistDataStore
import com.osint.scanner.data.models.AppSettings
import com.osint.scanner.data.models.HistoryList
import com.osint.scanner.data.models.StoredScanResults
import com.osint.scanner.data.models.WatchlistList
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object DataModule {

    @Provides @Singleton
    fun provideHistoryStore(@ApplicationContext ctx: Context): DataStore<HistoryList> =
        ctx.historyDataStore

    @Provides @Singleton
    fun provideWatchlistStore(@ApplicationContext ctx: Context): DataStore<WatchlistList> =
        ctx.watchlistDataStore

    @Provides @Singleton
    fun provideScanResultsStore(@ApplicationContext ctx: Context): DataStore<StoredScanResults> =
        ctx.scanResultsDataStore

    @Provides @Singleton
    fun provideSettingsStore(@ApplicationContext ctx: Context): DataStore<AppSettings> =
        ctx.settingsDataStore
}
