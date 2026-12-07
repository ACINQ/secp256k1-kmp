package fr.acinq.secp256k1.jni

import android.util.Log
import fr.acinq.secp256k1.Secp256k1
import fr.acinq.secp256k1.Secp256k1Jni
import java.util.*

public object Secp256k1JniAndroidLoader {
    @JvmStatic
    @Synchronized
    @Throws(Exception::class)
    public fun load(): Secp256k1 {
        try {
            System.loadLibrary("secp256k1-jni")
            return Secp256k1Jni
        } catch (ex: UnsatisfiedLinkError) {
            // Purposefully not using Android Log
            println("Could not load Android Secp256k1. Trying to extract JVM platform specific version.")
            // This is useful when running android code on a JVM, for example in unit tests: the native library can be provided
            // by the secp256k1-kmp-jni-jvm dependency. If that fails too, we report the original error.
            try {
                return Secp256k1JniJvmLoader.load()
            } catch (jvmEx: Throwable) {
                ex.addSuppressed(jvmEx)
                throw ex
            }

        }
    }
}
