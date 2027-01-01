package com.yourdomain.durgo

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.yourdomain.durgo.AppScreen
import com.yourdomain.durgo.DurgoViewModel
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.concurrent.thread

@RunWith(AndroidJUnit4::class)
class ForgotPasswordTest {

  private lateinit var app: Application
  private lateinit var viewModel: DurgoViewModel
  private val vaultDir get() = File(app.filesDir, "vault")

  private val oldPassword = "initial-correct-horse-2026"
  private val newPassword = "recovered-battery-staple-2027"

  @Before
  fun setUp() {
    app = ApplicationProvider.getApplicationContext()
    vaultDir.deleteRecursively()
  }

  @After
  fun tearDown() {
    try {
      viewModel.lockVault()
    } catch (_: Throwable) {
      // Ignore cleanup failures.
    }
    vaultDir.deleteRecursively()
  }

  /** Poll the ViewModel state flow until the condition holds or timeout. */
  private fun waitForState(timeoutMillis: Long = 60_000, block: (AppScreen) -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMillis
    while (System.currentTimeMillis() < deadline) {
      val state = viewModel.screen.value
      if (block(state)) return
      Thread.sleep(50)
    }
    throw AssertionError("Timed out waiting for state: last state was ${
      viewModel.screen.value
    }")
  }

  /** Wait until screen is Create and return it. */
  private fun waitForCreate(): AppScreen.Create {
    waitForState { it is AppScreen.Create }
    return viewModel.screen.value as AppScreen.Create
  }

  /** Wait until screen is Recovery and return the words. */
  private fun waitForRecovery(): List<String> {
    waitForState { it is AppScreen.Recovery }
    return (viewModel.screen.value as AppScreen.Recovery).words
  }

  /** Wait until screen is Unlocked. */
  private fun waitForUnlocked() {
    waitForState { it is AppScreen.Unlocked }
  }

  /** Wait until screen is Unlock (locked again). */
  private fun waitForUnlock() {
    waitForState { it is AppScreen.Unlock }
  }

  @Test
  fun forgotPasswordFlow_withRecoveryWords_oldPasswordStopsWorking() {
    viewModel = DurgoViewModel(app)

    // No vault exists: initial screen should be Create.
    val initial = viewModel.screen.value
    require(initial is AppScreen.Create) { "Expected Create screen, got $initial" }

    // ── Create vault ──
    viewModel.onPasswordChanged(oldPassword)
    viewModel.onConfirmChanged(oldPassword)
    viewModel.createVault()

    // The FFI create_vault calls RecoveryConfirmer on the IO thread, which
    // switches to Main to show the Recovery screen and blocks awaiting
    // user confirmation. Poll until Recovery appears.
    val words = waitForRecovery()
    require(words.size == 24) { "Expected 24 recovery words, got ${words.size}" }

    // Confirm recovery words (user wrote them down).
    viewModel.setRecoveryChecked(true)
    viewModel.confirmRecovery()

    // Vault should now be unlocked.
    waitForUnlocked()
    require(viewModel.screen.value is AppScreen.Unlocked)

    // ── Lock the vault ──
    viewModel.lockVault()
    waitForUnlock()

    // ── Forgot password? ──
    viewModel.showRecoveryReset()
    require(viewModel.screen.value is AppScreen.Recover)

    // Wrong recovery words: rejected, vault unchanged.
    viewModel.onRecoveryWordsChanged((1..24).joinToString(" ") { "abandon" })
    viewModel.onRecoverPasswordChanged(newPassword)
    viewModel.onRecoverConfirmChanged(newPassword)
    viewModel.recoverWithWords()
    waitForState {
      val s = viewModel.screen.value
      s is AppScreen.Recover && s.error != null && s.error.contains("Check the 24 recovery words")
    }

    // Correct recovery words + new password: resets the passphrase.
    viewModel.onRecoveryWordsChanged(words.joinToString(" "))
    viewModel.onRecoverPasswordChanged(newPassword)
    viewModel.onRecoverConfirmChanged(newPassword)
    viewModel.recoverWithWords()
    waitForUnlocked()
    require(viewModel.screen.value is AppScreen.Unlocked)

    // ── Old password no longer works ──
    viewModel.lockVault()
    waitForUnlock()

    viewModel.onUnlockPasswordChanged(oldPassword)
    viewModel.unlock()
    waitForState {
      val s = viewModel.screen.value
      s is AppScreen.Unlock && s.error != null && !s.busy &&
        s.error.contains("Couldn't unlock. Check your password.")
    }

    // New password works.
    viewModel.onUnlockPasswordChanged(newPassword)
    viewModel.unlock()
    waitForUnlocked()
    require(viewModel.screen.value is AppScreen.Unlocked)
  }
}
