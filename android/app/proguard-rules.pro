# Keep Retrofit models and Kotlinx-serialization generated classes.
-keep,allowobfuscation,allowshrinking class kotlin.Metadata
-keepattributes *Annotation*, InnerClasses
-dontwarn kotlinx.serialization.**
-keep,includedescriptorclasses class com.osint.scanner.data.models.**$$serializer { *; }
-keepclassmembers class com.osint.scanner.data.models.** { *; }
-keep class com.osint.scanner.data.models.** { *; }
