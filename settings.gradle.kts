pluginManagement {
    repositories {
        google()
        gradlePluginPortal()
        mavenCentral()
    }
}
rootProject.name = "secp256k1-kmp"

// Android artifacts can be skipped (iOS developers may want to skip them most of the time) by adding `skip.android=true`
// to `local.properties`, or by passing `-Pskip.android=true` to gradle.
// Other build files check whether the `:jni:android` project is included to know if android is enabled.
val skipAndroid = providers.gradleProperty("skip.android").orNull?.toBoolean()
    ?: File(rootDir, "local.properties").takeIf { it.exists() }
        ?.inputStream()?.use { java.util.Properties().apply { load(it) } }
        ?.getProperty("skip.android")?.toBoolean()
    ?: false

include(
    ":native",
    ":jni:jvm",
    ":jni:jvm:darwin",
    ":jni:jvm:linux",
    ":jni:jvm:mingw",
    ":jni:jvm:all",
    ":tests"
)

if (!skipAndroid) {
    println("building android library")
    include(":jni:android")
} else {
    println("skipping android build")
}
