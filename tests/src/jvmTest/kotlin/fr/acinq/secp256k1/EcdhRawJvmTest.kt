package fr.acinq.secp256k1

import java.security.MessageDigest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals

class EcdhRawJvmTest {

    @Test
    fun ecdhIsSha256OfCompressedSharedPoint() {
        repeat(200) {
            val priv = Random.nextBytes(32)
            val pub = Secp256k1.pubkeyCreate(Random.nextBytes(32))
            val x = Secp256k1.ecdhRaw(priv, pub)
            // libsecp256k1's default ecdh hash is sha256(0x02 or 0x03 by parity of y || x).
            val y = Secp256k1.pubKeyTweakMul(pub, priv).copyOfRange(33, 65)
            val prefix = (0x02 or (y[31].toInt() and 1)).toByte()
            val expected = MessageDigest.getInstance("SHA-256").digest(byteArrayOf(prefix) + x)
            assertContentEquals(expected, Secp256k1.ecdh(priv, pub))
        }
    }
}