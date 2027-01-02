package com.yourdomain.durgo

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.vault_ffi.FfiException
import uniffi.vault_ffi.RecoveryConfirmer
import uniffi.vault_ffi.createVault
import uniffi.vault_ffi.unlockWithRecoveryKey

@RunWith(AndroidJUnit4::class)
class SecurityFlowTest {
  private val oldPassword = "security-old-correct-horse-2026"
  private val newPassword = "security-new-battery-staple-2027"
  private lateinit var app: Application
  private lateinit var vaultDir: File
  private var originalRecovery: String = ""
  private var viewModel: DurgoViewModel? = null

  @Before
  fun setUp() {
    app = ApplicationProvider.getApplicationContext()
    vaultDir = File(app.filesDir, "vault")
    vaultDir.deleteRecursively()
    val confirmer = object : RecoveryConfirmer {
      override fun confirmRecoveryKey(mnemonic: ByteArray): Boolean {
        originalRecovery = mnemonic.toString(Charsets.UTF_8)
        return true
      }
    }
    val vault = createVault(
      destinationPath = vaultDir.absolutePath,
      passphrase = oldPassword.toByteArray(),
      confirmer = confirmer,
      cancel = null,
      progress = null,
    )
    // Release the writer lock so the ViewModel can open the same directory.
    vault.lock()
  }

  @After
  fun tearDown() {
    try { viewModel?.lockVault() } catch (_: Throwable) {}
    vaultDir.deleteRecursively()
  }

  private fun waitUntil(timeoutMs: Long = 60_000, condition: () -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (System.currentTimeMillis() < deadline) {
      if (condition()) return
      Thread.sleep(40)
    }
    throw AssertionError("timed out waiting for security flow")
  }

  @Test
  fun changePassword_andRotateRecovery_oldCredentialsStopWorking() {
    val vm = DurgoViewModel(app)
    viewModel = vm

    vm.onUnlockPasswordChanged(oldPassword)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }

    // Change password through the Security panel wiring.
    vm.changePassword(oldPassword, newPassword, newPassword)
    waitUntil { vm.security.value.passwordChanged || vm.security.value.error != null }
    assertTrue(vm.security.value.error ?: "ok", vm.security.value.passwordChanged)

    vm.lockVault()
    waitUntil { vm.screen.value is AppScreen.Unlock }

    vm.onUnlockPasswordChanged(oldPassword)
    vm.unlock()
    waitUntil {
      val s = vm.screen.value
      s is AppScreen.Unlock && s.error != null && !s.busy
    }
    vm.onUnlockPasswordChanged(newPassword)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }

    // Rotate the recovery key, capturing the new mnemonic from UI state.
    vm.startRecoveryRotation(newPassword)
    var newRecoveryWords: List<String>? = null
    waitUntil {
      val words = vm.security.value.recoveryWords
      if (words != null) {
        newRecoveryWords = words
        true
      } else {
        false
      }
    }
    assertNotNull(newRecoveryWords)
    assertEquals(24, newRecoveryWords!!.size)
    vm.confirmRecoveryRotation()
    waitUntil { vm.security.value.recoveryDone || vm.security.value.error != null }
    assertTrue(vm.security.value.error ?: "ok", vm.security.value.recoveryDone)

    // After lock, old recovery is rejected and the new one unlocks.
    vm.lockVault()
    val oldRecoveryError = runCatching {
      unlockWithRecoveryKey(vaultDir.absolutePath, originalRecovery.toByteArray(), null, null)
    }.exceptionOrNull()
    assertTrue(oldRecoveryError is FfiException.WrongCredentialOrDamagedHeader)

    val newRecovery = newRecoveryWords!!.joinToString(" ")
    val opened = unlockWithRecoveryKey(
      vaultDir.absolutePath, newRecovery.toByteArray(), null, null,
    )
    assertEquals(0, opened.listItems(null).size)
    opened.lock()
  }
}
