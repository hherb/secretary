package org.secretary.browse

import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class UnlockCredentialTest {
    @Test
    fun `a password credential opens via openWithPassword with the password bytes`() = runTest {
        val port = FakeVaultOpenPort()
        openWithCredential(port, "/vault", UnlockCredential.Password(byteArrayOf(1, 2, 3)))
        assertEquals(1, port.openedWithPassword.size)
        assertArrayEquals(byteArrayOf(1, 2, 3), port.openedWithPassword[0])
        assertTrue(port.openedWithRecovery.isEmpty(), "recovery path must not fire for a password credential")
    }

    @Test
    fun `a rollback-reset credential opens via the reset with the password bytes`() = runTest {
        val port = FakeVaultOpenPort()
        openWithCredential(port, "/vault", UnlockCredential.RollbackReset(byteArrayOf(1, 2, 3)))
        assertEquals(1, port.resetWithPassword.size)
        assertArrayEquals(byteArrayOf(1, 2, 3), port.resetWithPassword[0])
        assertTrue(port.openedWithPassword.isEmpty(), "a reset must not also run the plain open")
    }

    @Test
    fun `a plain password credential never resets sync state`() = runTest {
        val port = FakeVaultOpenPort()
        openWithCredential(port, "/vault", UnlockCredential.Password(byteArrayOf(1)))
        assertTrue(port.resetWithPassword.isEmpty(), "the reset is never automatic")
    }

    @Test
    fun `a failed reset propagates its error`() = runTest {
        val port = FakeVaultOpenPort(resetError = VaultBrowseError.WrongPasswordOrCorrupt)
        val thrown = runCatching {
            openWithCredential(port, "/vault", UnlockCredential.RollbackReset(byteArrayOf(9)))
        }.exceptionOrNull()
        assertEquals(VaultBrowseError.WrongPasswordOrCorrupt, thrown)
    }

    @Test
    fun `a recovery credential opens via openWithRecovery with the phrase bytes`() = runTest {
        val port = FakeVaultOpenPort()
        openWithCredential(port, "/vault", UnlockCredential.Recovery(byteArrayOf(7, 7, 9)))
        assertEquals(1, port.openedWithRecovery.size)
        assertArrayEquals(byteArrayOf(7, 7, 9), port.openedWithRecovery[0])
        assertTrue(port.openedWithPassword.isEmpty(), "password path must not fire for a recovery credential")
    }

    @Test
    fun `a device-secret credential opens via openWithDeviceSecret with the uuid and secret bytes`() = runTest {
        val port = FakeVaultOpenPort()
        val uuid = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
        val secret = ByteArray(32) { it.toByte() }
        openWithCredential(port, "/vault", UnlockCredential.DeviceSecret(uuid, secret))
        assertEquals(1, port.openedWithDeviceSecret.size)
        val (openedUuid, openedSecret) = port.openedWithDeviceSecret[0]
        assertArrayEquals(uuid, openedUuid)
        assertArrayEquals(secret, openedSecret)
        assertTrue(port.openedWithPassword.isEmpty(), "password path must not fire for a device-secret credential")
        assertTrue(port.openedWithRecovery.isEmpty(), "recovery path must not fire for a device-secret credential")
    }

    @Test
    fun `secret exposes the underlying bytes for both arms`() {
        assertArrayEquals(byteArrayOf(4, 5), UnlockCredential.Password(byteArrayOf(4, 5)).secret)
        assertArrayEquals(byteArrayOf(6), UnlockCredential.Recovery(byteArrayOf(6)).secret)
        assertArrayEquals(byteArrayOf(7), UnlockCredential.RollbackReset(byteArrayOf(7)).secret)
    }

    @Test
    fun `a device-secret open propagates an injected error`() = runTest {
        val port = FakeVaultOpenPort(deviceSecretError = VaultBrowseError.WrongDeviceSecretOrCorrupt)
        assertThrows(VaultBrowseError.WrongDeviceSecretOrCorrupt::class.java) {
            kotlinx.coroutines.runBlocking {
                openWithCredential(port, "/vault", UnlockCredential.DeviceSecret(ByteArray(16), byteArrayOf(1)))
            }
        }
    }
}
