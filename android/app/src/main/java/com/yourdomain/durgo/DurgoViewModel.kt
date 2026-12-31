package com.yourdomain.durgo

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import java.io.File
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import uniffi.vault_ffi.CancelToken
import uniffi.vault_ffi.FfiException
import uniffi.vault_ffi.Progress
import uniffi.vault_ffi.ProgressListener
import uniffi.vault_ffi.RecoveryConfirmer
import uniffi.vault_ffi.Vault
import uniffi.vault_ffi.createVault
import uniffi.vault_ffi.unlockWithPassphrase

sealed interface AppScreen {
  data class Create(
    val passphrase: String = "",
    val confirm: String = "",
    val busy: Boolean = false,
    val error: String? = null,
    val vaultExists: Boolean = false,
  ) : AppScreen

  data class Recovery(
    val words: List<String>,
    val checked: Boolean = false,
    val submitting: Boolean = false,
  ) : AppScreen

  data class Unlock(
    val passphrase: String = "",
    val busy: Boolean = false,
    val error: String? = null,
    val showMemoryPrompt: Boolean = false,
  ) : AppScreen

  data class Unlocked(val message: String) : AppScreen
}

class DurgoViewModel(application: Application) : AndroidViewModel(application) {
  private val vaultDir = File(application.filesDir, "vault")
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

  private val _screen = MutableStateFlow<AppScreen>(initialScreen())
  val screen: StateFlow<AppScreen> = _screen.asStateFlow()

  @Volatile
  private var operationId: Long = 0L

  @Volatile
  private var pendingConfirmation: CompletableDeferred<Boolean>? = null

  private var activeToken: CancelToken? = null
  private var activeVault: Vault? = null

  private fun initialScreen(): AppScreen =
    if (vaultDir.exists()) AppScreen.Unlock() else AppScreen.Create()

  private fun readableError(message: String?, fallback: String): String =
    (message ?: fallback).replaceFirstChar { it.uppercase() }

  private fun nextOperation(): Long {
    operationId += 1
    return operationId
  }

  private fun lockActiveVault() {
    activeVault?.let { vault ->
      try {
        vault.lock()
      } catch (_: Throwable) {
        // The session is dropped below regardless; keys are zeroized on drop.
      }
    }
    activeVault = null
  }

  private fun cancelInflight() {
    pendingConfirmation?.complete(false)
    pendingConfirmation = null
    activeToken?.cancel()
    activeToken = null
    operationId += 1
  }

  fun onPassphraseChanged(value: String) {
    val state = _screen.value as? AppScreen.Create ?: return
    if (!state.busy) {
      _screen.value = state.copy(passphrase = value, error = null)
    }
  }

  fun onConfirmChanged(value: String) {
    val state = _screen.value as? AppScreen.Create ?: return
    if (!state.busy) {
      _screen.value = state.copy(confirm = value, error = null)
    }
  }

  fun createVault() {
    val state = _screen.value as? AppScreen.Create ?: return
    if (state.busy) return
    val passphrase = state.passphrase
    val validation = when {
      passphrase.codePointCount(0, passphrase.length) < 12 -> "Use at least 12 characters."
      passphrase != state.confirm -> "The passphrases do not match."
      passphrase.toByteArray(Charsets.UTF_8).size > 4096 -> "That passphrase is too long."
      vaultDir.exists() -> "A vault already exists on this device. Unlock it instead."
      else -> null
    }
    if (validation != null) {
      _screen.value = state.copy(error = validation, vaultExists = vaultDir.exists())
      return
    }

    val passphraseBytes = passphrase.toByteArray(Charsets.UTF_8)
    _screen.value = AppScreen.Create(busy = true, vaultExists = false)
    val id = nextOperation()
    val token = CancelToken()
    activeToken = token

    val confirmer = object : RecoveryConfirmer {
      override fun confirmRecoveryKey(mnemonic: ByteArray): Boolean {
        val decoded = mnemonic.toString(Charsets.UTF_8)
        mnemonic.fill(0)
        if (id != operationId) return false
        val words = decoded.split(Regex("\\s+")).filter { it.isNotBlank() }
        val decision = CompletableDeferred<Boolean>()
        pendingConfirmation = decision
        scope.launch(Dispatchers.Main.immediate) {
          if (id == operationId) {
            _screen.value = AppScreen.Recovery(words = words)
          } else {
            decision.complete(false)
          }
        }
        return runBlocking { decision.await() }
      }
    }

    val progress = object : ProgressListener {
      override fun onProgress(progress: Progress) = Unit
    }

    scope.launch(Dispatchers.IO) {
      try {
        val vault = createVault(
          destinationPath = vaultDir.absolutePath,
          passphrase = passphraseBytes,
          confirmer = confirmer,
          cancel = token,
          progress = progress,
        )
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeVault = vault
            activeToken = null
            pendingConfirmation = null
            _screen.value = AppScreen.Unlocked("Your vault is ready and unlocked.")
          } else {
            runCatching { vault.lock() }
          }
        }
      } catch (error: FfiException) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            pendingConfirmation = null
            _screen.value = if (error is FfiException.Cancelled) {
              AppScreen.Create(vaultExists = vaultDir.exists())
            } else {
              AppScreen.Create(
                error = readableError(error.message, "Could not create the vault."),
                vaultExists = vaultDir.exists(),
              )
            }
          }
        }
      } catch (_: Throwable) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            pendingConfirmation = null
            _screen.value = AppScreen.Create(
              error = "Could not create the vault.",
              vaultExists = vaultDir.exists(),
            )
          }
        }
      } finally {
        passphraseBytes.fill(0)
      }
    }
  }

  fun cancelCreate() {
    cancelInflight()
    _screen.value = AppScreen.Create(vaultExists = vaultDir.exists())
  }

  fun setRecoveryChecked(checked: Boolean) {
    val state = _screen.value as? AppScreen.Recovery ?: return
    if (!state.submitting) {
      _screen.value = state.copy(checked = checked)
    }
  }

  fun confirmRecovery() {
    val state = _screen.value as? AppScreen.Recovery ?: return
    if (!state.checked || state.submitting) return
    _screen.value = state.copy(submitting = true)
    pendingConfirmation?.complete(true)
  }

  fun cancelRecovery() {
    cancelInflight()
    _screen.value = AppScreen.Create(vaultExists = vaultDir.exists())
  }

  fun showUnlock() {
    cancelInflight()
    lockActiveVault()
    _screen.value = AppScreen.Unlock()
  }

  fun onUnlockPassphraseChanged(value: String) {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (!state.busy) {
      _screen.value = state.copy(passphrase = value, error = null)
    }
  }

  fun unlock(allowHighMemory: Boolean = false) {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (state.busy) return
    val passphrase = state.passphrase
    if (passphrase.isEmpty()) {
      _screen.value = state.copy(error = "Enter your passphrase.", showMemoryPrompt = false)
      return
    }
    val passphraseBytes = passphrase.toByteArray(Charsets.UTF_8)
    _screen.value = AppScreen.Unlock(busy = true)
    val id = nextOperation()
    val token = CancelToken()
    activeToken = token

    scope.launch(Dispatchers.IO) {
      try {
        val vault = unlockWithPassphrase(
          vaultDir = vaultDir.absolutePath,
          passphrase = passphraseBytes,
          allowHighMemoryKdf = allowHighMemory,
          cancel = token,
          progress = null,
        )
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeVault = vault
            activeToken = null
            _screen.value = AppScreen.Unlocked("Your vault is unlocked on this device.")
          } else {
            runCatching { vault.lock() }
          }
        }
      } catch (error: FfiException) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            _screen.value = when (error) {
              is FfiException.KdfMemoryExceeded -> AppScreen.Unlock(
                passphrase = passphrase,
                showMemoryPrompt = true,
              )
              is FfiException.Cancelled -> AppScreen.Unlock()
              else -> AppScreen.Unlock(
                error = readableError(error.message, "Could not unlock the vault."),
              )
            }
          }
        }
      } catch (_: Throwable) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            _screen.value = AppScreen.Unlock(error = "Could not unlock the vault.")
          }
        }
      } finally {
        passphraseBytes.fill(0)
      }
    }
  }

  fun dismissMemoryPrompt() {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (!state.busy) {
      _screen.value = AppScreen.Unlock()
    }
  }

  fun retryHighMemory() {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (!state.busy) {
      _screen.value = state.copy(showMemoryPrompt = false)
      unlock(allowHighMemory = true)
    }
  }

  fun cancelUnlock() {
    cancelInflight()
    _screen.value = AppScreen.Unlock()
  }

  fun lockVault() {
    cancelInflight()
    lockActiveVault()
    _screen.value = if (vaultDir.exists()) AppScreen.Unlock() else AppScreen.Create()
  }

  fun onBackground() {
    cancelInflight()
    lockActiveVault()
    _screen.value = if (vaultDir.exists()) AppScreen.Unlock() else AppScreen.Create()
  }

  override fun onCleared() {
    cancelInflight()
    lockActiveVault()
    scope.cancel()
    super.onCleared()
  }
}
