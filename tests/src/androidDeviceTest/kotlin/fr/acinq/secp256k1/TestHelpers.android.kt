package fr.acinq.secp256k1

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement

actual fun readResourceAsJson(filename: String): JsonElement {
    // commonTest resources are packaged as java resources in the test APK.
    val inputStream = object {}.javaClass.classLoader!!.getResourceAsStream(filename) ?: error("resource not found: $filename")
    val raw = inputStream.bufferedReader().use { it.readText() }
    val format = Json { ignoreUnknownKeys = true }
    return format.parseToJsonElement(raw)
}

actual fun readEnvironmentVariable(name: String): String? {
    return System.getenv(name)
}
