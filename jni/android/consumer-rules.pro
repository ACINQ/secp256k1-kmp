# Keep JNI loader used via reflection on Android; prevents R8 stripping.
# Intentionally broader than Android’s guidance: this is a tiny JNI wrapper and
# APK size is dominated by native libs, so simplicity/maintainability wins.
-keep class fr.acinq.secp256k1.jni.** { *; }

# Looked up by name from native code (FindClass + ThrowNew) to report errors.
-keep class fr.acinq.secp256k1.Secp256k1Exception { *; }

# Holds the native methods: JNI symbol names are derived from this class name.
-keep class fr.acinq.secp256k1.Secp256k1CFunctions { *; }
