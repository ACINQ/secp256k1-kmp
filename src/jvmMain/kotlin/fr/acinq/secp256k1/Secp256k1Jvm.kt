/*
 * Copyright 2020 ACINQ SAS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package fr.acinq.secp256k1

import fr.acinq.secp256k1.jni.Secp256k1JniJvmLoader

/**
 * On Android, the native library is shipped and loaded by the secp256k1-kmp-jni-android artifact, which we cannot depend on.
 * On other JVM platforms, the native library is embedded in the secp256k1-kmp-jni-jvm-<os> artifacts and extracted by [Secp256k1JniJvmLoader].
 */
private fun tryLoadAndroid(): Secp256k1? {
    return try {
        val cls = Class.forName("fr.acinq.secp256k1.jni.Secp256k1JniAndroidLoader")
        val load = cls.getMethod("load")
        load.invoke(null) as Secp256k1
    } catch (ex: ClassNotFoundException) {
        null
    }
}

internal actual fun getSecpk256k1(): Secp256k1 = tryLoadAndroid() ?: Secp256k1JniJvmLoader.load()
