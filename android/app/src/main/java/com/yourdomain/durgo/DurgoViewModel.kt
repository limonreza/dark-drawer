package com.yourdomain.durgo

import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.lifecycle.AndroidViewModel
import java.io.File
import java.io.IOException
import java.util.Locale
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import uniffi.vault_ffi.BundleFormat
import uniffi.vault_ffi.BundleSourceInput
import uniffi.vault_ffi.CancelToken
import uniffi.vault_ffi.FfiException
import uniffi.vault_ffi.VaultCredential
import uniffi.vault_ffi.importBundle
import uniffi.vault_ffi.verifyBundleFull
import uniffi.vault_ffi.verifyBundleQuick
import uniffi.vault_ffi.ImportPolicy
import uniffi.vault_ffi.ImportResult
import uniffi.vault_ffi.ItemInfo
import uniffi.vault_ffi.MediaKind
import uniffi.vault_ffi.Progress
import uniffi.vault_ffi.ProgressListener
import uniffi.vault_ffi.RecoveryConfirmer
import uniffi.vault_ffi.ScrubStatus
import uniffi.vault_ffi.ThumbnailFormat
import uniffi.vault_ffi.Vault
import uniffi.vault_ffi.createVault
import uniffi.vault_ffi.unlockWithPassphrase
import uniffi.vault_ffi.unlockWithRecoveryKey
import androidx.media3.common.Player
import androidx.media3.common.PlaybackException
import androidx.media3.common.Timeline
import androidx.media3.common.MediaItem
import androidx.media3.exoplayer.ExoPlayer

sealed interface AppScreen {
  data class Create(
    val password: String = "",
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
    val password: String = "",
    val busy: Boolean = false,
    val error: String? = null,
    val showMemoryPrompt: Boolean = false,
    val info: String? = null,
  ) : AppScreen

  data class Recover(
    val recoveryWords: String = "",
    val password: String = "",
    val confirm: String = "",
    val busy: Boolean = false,
    val error: String? = null,
  ) : AppScreen

  data class Unlocked(val message: String) : AppScreen
}

data class GalleryItem(
  val id: String,
  val folderId: String?,
  val name: String,
  val mime: String,
  val kind: MediaKind,
  val scrub: ScrubStatus,
  val size: ULong,
  val chunkSize: ULong,
  val hasThumbnail: Boolean,
  val durationMs: Long,
  val thumbnail: ImageBitmap?,
)

sealed interface PlayerState {
  object Idle : PlayerState
  data class Playing(val item: GalleryItem) : PlayerState
  data class Paused(val item: GalleryItem) : PlayerState
  data class Error(val message: String) : PlayerState
}

data class ConsentPrompt(
  val fileName: String,
  val body: String,
)

data class ViewerState(
  val item: GalleryItem,
  val image: ImageBitmap? = null,
  val loading: Boolean = false,
  val error: String? = null,
)

data class FolderItem(
  val id: String,
  val parentId: String?,
  val name: String,
)

enum class GalleryTab { PHOTOS, ALBUMS, FILES }

enum class AppPanel { BACKUP, SECURITY }

enum class BackupBusyKind { EXPORT, QUICK_VERIFY, FULL_VERIFY, RESTORE }

enum class BackupFormatChoice { ARCHIVE, FOLDER, PARTS }

data class SecurityUiState(
  val busy: Boolean = false,
  val error: String? = null,
  val passwordChanged: Boolean = false,
  val recoveryWords: List<String>? = null,
  val recoveryDone: Boolean = false,
)

data class BackupUiState(
  val busy: Boolean = false,
  val busyKind: BackupBusyKind? = null,
  val headline: String = "",
  val completed: ULong = 0u,
  val total: ULong? = null,
  val quickResult: String? = null,
  val fullResult: String? = null,
  val result: String? = null,
  val error: String? = null,
  val restoreSucceeded: Boolean = false,
) {
  val indeterminate: Boolean get() = total == null || total == 0uL
}

data class GalleryUiState(
  val items: List<GalleryItem> = emptyList(),
  val folders: List<FolderItem> = emptyList(),
  val tab: GalleryTab = GalleryTab.PHOTOS,
  val openFolderId: String? = null,
  val panel: AppPanel? = null,
  val loading: Boolean = false,
  val notice: String? = null,
  val importing: Boolean = false,
  val importIndex: Int = 0,
  val importTotal: Int = 0,
  val importCompleted: ULong = 0u,
  val importTotalBytes: ULong? = null,
  val pendingConsent: ConsentPrompt? = null,
  val viewer: ViewerState? = null,
  val deleteCandidate: GalleryItem? = null,
  val deleting: Boolean = false,
)

private sealed interface FileImport {
  data class Imported(val result: ImportResult) : FileImport
  data object Skipped : FileImport
  data object Cancelled : FileImport
  data object Failed : FileImport
}

class DurgoViewModel(application: Application) : AndroidViewModel(application) {
  private val vaultDir = File(application.filesDir, "vault")
  private val recency = GalleryRecencyStore(application)
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

  private val _screen = MutableStateFlow<AppScreen>(initialScreen())
  val screen: StateFlow<AppScreen> = _screen.asStateFlow()

  private val _gallery = MutableStateFlow(GalleryUiState())
  val gallery: StateFlow<GalleryUiState> = _gallery.asStateFlow()

  private val _backup = MutableStateFlow(BackupUiState())
  val backup: StateFlow<BackupUiState> = _backup.asStateFlow()

  private val _security = MutableStateFlow(SecurityUiState())
  val security: StateFlow<SecurityUiState> = _security.asStateFlow()

  @Volatile
  private var pendingRecoveryRotation: CompletableDeferred<Boolean>? = null

  private val _welcomeRestore = MutableStateFlow(false)
  val welcomeRestore: StateFlow<Boolean> = _welcomeRestore.asStateFlow()

  @Volatile
  private var backupToken: CancelToken? = null

  @Volatile
  private var operationId: Long = 0L

  @Volatile
  private var importId: Long = 0L

  @Volatile
  private var currentImportRun: Long = 0L

  @Volatile
  private var pendingConfirmation: CompletableDeferred<Boolean>? = null

  @Volatile
  private var pendingConsentDecision: CompletableDeferred<Boolean>? = null

  @Volatile
  private var activeImportToken: CancelToken? = null

  @Volatile
  private var pickerPending = false

  private var activeToken: CancelToken? = null
  private var activeVault: Vault? = null

  @Volatile
  private var _player: ExoPlayer? = null
  val player: ExoPlayer?
    get() = _player
  private val _playerState = MutableStateFlow<PlayerState>(PlayerState.Idle)
  val playerState: StateFlow<PlayerState> = _playerState.asStateFlow()

  init {
    cleanStaleImportFiles(application)
    BackupStorage.cleanStaleStaging(application)
  }

  fun showWelcomeRestore() {
    _welcomeRestore.value = true
  }

  fun hideWelcomeRestore() {
    if (!_backup.value.busy) _welcomeRestore.value = false
  }

  private fun initialScreen(): AppScreen =
    if (vaultDir.exists()) AppScreen.Unlock() else AppScreen.Create()

  private fun readableError(message: String?, fallback: String): String =
    (message ?: fallback).replaceFirstChar { it.uppercase() }

  private fun nextOperation(): Long {
    operationId += 1
    return operationId
  }

  private fun lockActiveVault() {
    stopPlayer()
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
    pendingRecoveryRotation?.complete(false)
    pendingRecoveryRotation = null
    activeToken?.cancel()
    activeToken = null
    operationId += 1
  }

  private fun cancelImportInternal() {
    importId += 1
    currentImportRun = 0L
    pendingConsentDecision?.complete(false)
    pendingConsentDecision = null
    activeImportToken?.cancel()
    activeImportToken = null
  }

  private fun clearGallery() {
    cancelImportInternal()
    _gallery.value = GalleryUiState()
    _security.value = SecurityUiState()
  }

  fun onPasswordChanged(value: String) {
    val state = _screen.value as? AppScreen.Create ?: return
    if (!state.busy) {
      _screen.value = state.copy(password = value, error = null)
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
    val password = state.password
    val validation = when {
      password.codePointCount(0, password.length) < 12 -> "Use at least 12 characters."
      password != state.confirm -> "The passwords do not match."
      password.toByteArray(Charsets.UTF_8).size > 4096 -> "That password is too long."
      vaultDir.exists() -> "A vault already exists on this device. Unlock it instead."
      else -> null
    }
    if (validation != null) {
      _screen.value = state.copy(error = validation, vaultExists = vaultDir.exists())
      return
    }

    val passwordBytes = password.toByteArray(Charsets.UTF_8)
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
          passphrase = passwordBytes,
          confirmer = confirmer,
          cancel = token,
          progress = progress,
        )
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeVault = vault
            activeToken = null
            pendingConfirmation = null
            clearGallery()
            _gallery.update { it.copy(loading = true) }
            _screen.value = AppScreen.Unlocked("Your vault is ready and unlocked.")
            refreshGallery(vault, id)
          } else {
            try {
              vault.lock()
            } catch (_: Throwable) {
              // Session is dropped; keys are zeroized on drop.
            }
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
        passwordBytes.fill(0)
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
    clearGallery()
    lockActiveVault()
    _screen.value = AppScreen.Unlock()
  }

  fun showRecoveryReset() {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (state.busy) return
    _screen.value = AppScreen.Recover()
  }

  fun onRecoveryWordsChanged(value: String) {
    val state = _screen.value as? AppScreen.Recover ?: return
    if (!state.busy) {
      _screen.value = state.copy(recoveryWords = value, error = null)
    }
  }

  fun onRecoverPasswordChanged(value: String) {
    val state = _screen.value as? AppScreen.Recover ?: return
    if (!state.busy) {
      _screen.value = state.copy(password = value, error = null)
    }
  }

  fun onRecoverConfirmChanged(value: String) {
    val state = _screen.value as? AppScreen.Recover ?: return
    if (!state.busy) {
      _screen.value = state.copy(confirm = value, error = null)
    }
  }

  fun recoverWithWords() {
    val state = _screen.value as? AppScreen.Recover ?: return
    if (state.busy) return
    val words = state.recoveryWords.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
    val normalizedRecovery = words.joinToString(" ").lowercase()
    val password = state.password
    val validation = when {
      words.isEmpty() -> "Enter your 24 recovery words."
      words.size != 24 -> "Enter all 24 recovery words."
      password.codePointCount(0, password.length) < 12 -> "Use at least 12 characters."
      password != state.confirm -> "The passwords do not match."
      password.toByteArray(Charsets.UTF_8).size > 4096 -> "That password is too long."
      !vaultDir.exists() -> "No vault exists on this device yet."
      else -> null
    }
    if (validation != null) {
      _screen.value = state.copy(error = validation)
      return
    }

    val recoveryBytes = normalizedRecovery.toByteArray(Charsets.UTF_8)
    val passwordBytes = password.toByteArray(Charsets.UTF_8)
    _screen.value = AppScreen.Recover(busy = true)
    val id = nextOperation()
    val token = CancelToken()
    activeToken = token

    scope.launch(Dispatchers.IO) {
      var opened: Vault? = null
      try {
        val vault = unlockWithRecoveryKey(
          vaultDir = vaultDir.absolutePath,
          recoveryKey = recoveryBytes,
          cancel = token,
          progress = null,
        )
        opened = vault
        vault.resetPassphraseWithRecovery(
          recoveryKey = recoveryBytes,
          newPassphrase = passwordBytes,
          cancel = token,
        )
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeVault = vault
            activeToken = null
            clearGallery()
            _gallery.update { it.copy(loading = true) }
            _screen.value = AppScreen.Unlocked("Your password was changed and your vault is unlocked.")
            refreshGallery(vault, id)
          } else {
            try {
              vault.lock()
            } catch (_: Throwable) {
              // Session is dropped; keys are zeroized on drop.
            }
          }
        }
      } catch (error: FfiException) {
        try {
          opened?.lock()
        } catch (_: Throwable) {
          // Session is dropped; keys are zeroized on drop.
        }
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            _screen.value = when (error) {
              is FfiException.Cancelled -> AppScreen.Recover()
              else -> AppScreen.Recover(error = readableRecoverError(error))
            }
          }
        }
      } catch (_: Throwable) {
        try {
          opened?.lock()
        } catch (_: Throwable) {
          // Session is dropped; keys are zeroized on drop.
        }
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            _screen.value = AppScreen.Recover(error = "Could not recover the vault.")
          }
        }
      } finally {
        recoveryBytes.fill(0)
        passwordBytes.fill(0)
      }
    }
  }

  fun cancelRecover() {
    cancelInflight()
    _screen.value = AppScreen.Unlock()
  }

  private fun readableRecoverError(error: FfiException): String = when (error) {
    is FfiException.InvalidRecoveryPhrase,
    is FfiException.WrongCredentialOrDamagedHeader,
    is FfiException.HeaderIntegrity,
    is FfiException.MalformedHeader,
    -> "Couldn't recover. Check the 24 recovery words. If they are correct, the vault may be damaged."
    else -> readableError(error.message, "Could not recover the vault.")
  }

  fun onUnlockPasswordChanged(value: String) {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (!state.busy) {
      _screen.value = state.copy(password = value, error = null)
    }
  }

  private fun readableUnlockError(error: FfiException): String = when (error) {
    is FfiException.WrongCredentialOrDamagedHeader,
    is FfiException.HeaderIntegrity,
    is FfiException.MalformedHeader,
    -> "Couldn't unlock. Check your password. If it is correct, the vault may be damaged."
    else -> readableError(error.message, "Could not unlock the vault.")
  }

  fun unlock(allowHighMemory: Boolean = false) {
    val state = _screen.value as? AppScreen.Unlock ?: return
    if (state.busy) return
    val password = state.password
    if (password.isEmpty()) {
      _screen.value = state.copy(error = "Enter your password.", showMemoryPrompt = false)
      return
    }
    val passwordBytes = password.toByteArray(Charsets.UTF_8)
    _screen.value = AppScreen.Unlock(busy = true)
    val id = nextOperation()
    val token = CancelToken()
    activeToken = token

    scope.launch(Dispatchers.IO) {
      try {
        val vault = unlockWithPassphrase(
          vaultDir = vaultDir.absolutePath,
          passphrase = passwordBytes,
          allowHighMemoryKdf = allowHighMemory,
          cancel = token,
          progress = null,
        )
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeVault = vault
            activeToken = null
            clearGallery()
            _gallery.update { it.copy(loading = true) }
            _screen.value = AppScreen.Unlocked("Your vault is unlocked on this device.")
            refreshGallery(vault, id)
          } else {
            try {
              vault.lock()
            } catch (_: Throwable) {
              // Session is dropped; keys are zeroized on drop.
            }
          }
        }
      } catch (error: FfiException) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            activeToken = null
            _screen.value = when (error) {
              is FfiException.KdfMemoryExceeded -> AppScreen.Unlock(
                password = password,
                showMemoryPrompt = true,
              )
              is FfiException.Cancelled -> AppScreen.Unlock()
              else -> AppScreen.Unlock(
                error = readableUnlockError(error),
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
        passwordBytes.fill(0)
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

  fun isPickerPending(): Boolean = pickerPending

  fun onPickerLaunched() {
    pickerPending = true
  }

  fun onPickerResult() {
    pickerPending = false
  }

  fun onForeground() {
    if (pickerPending) {
      // Returned from the picker without a result (for example via Home);
      // lock as for any other background exit.
      onBackground()
    }
  }

  fun lockVault() {
    cancelInflight()
    clearGallery()
    lockActiveVault()
    _screen.value = if (vaultDir.exists()) AppScreen.Unlock() else AppScreen.Create()
  }

  fun onBackground() {
    cancelInflight()
    clearGallery()
    lockActiveVault()
    _screen.value = if (vaultDir.exists()) AppScreen.Unlock() else AppScreen.Create()
  }

  // ── Gallery and import ───────────────────────────────────────────────

  private suspend fun loadGalleryItems(vault: Vault, cancel: CancelToken? = null): List<GalleryItem>? {
    return try {
      val raw: List<ItemInfo> = vault.listItems(cancel)
      // The manifest stores items sorted by random file ID, not addition time.
      // Apply the device-local recency order (newest first); see GalleryRecencyStore.
      val orders = recency.ordersFor(raw.map { bytesToHex(it.fileId) })
      raw.map { info ->
        val thumbnail = if (info.hasThumbnail) {
          try {
            val data = vault.getThumbnail(info.fileId, cancel)?.data
            decodeStoredThumbnail(data)?.asImageBitmap()
          } catch (_: Throwable) {
            null
          }
        } else {
          null
        }
        GalleryItem(
          id = bytesToHex(info.fileId),
          folderId = info.folderId?.let { bytesToHex(it) },
          name = info.name.toString(Charsets.UTF_8),
          mime = info.mime,
          kind = info.kind,
          scrub = info.scrub,
          size = info.size,
          chunkSize = info.chunkSize,
          hasThumbnail = info.hasThumbnail,
          durationMs = info.durationMs?.toLong() ?: 0L,
          thumbnail = thumbnail,
        )
      }.sortedByDescending { orders[it.id] ?: 0L }
    } catch (_: Throwable) {
      null
    }
  }

  private suspend fun loadFolders(vault: Vault): List<FolderItem> {
    return try {
      vault.listFolders(null).map { folder ->
        FolderItem(
          id = bytesToHex(folder.folderId),
          parentId = folder.parentId?.let { bytesToHex(it) },
          name = folder.name.toString(Charsets.UTF_8),
        )
      }
    } catch (_: Throwable) {
      emptyList()
    }
  }

  private fun refreshGallery(vault: Vault, id: Long) {
    scope.launch(Dispatchers.IO) {
      val items = loadGalleryItems(vault) ?: return@launch
      val folders = loadFolders(vault)
      withContext(Dispatchers.Main.immediate) {
        if (id == operationId && activeVault === vault) {
          _gallery.update { it.copy(items = items, folders = folders, loading = false) }
        }
      }
    }
  }

  fun selectTab(tab: GalleryTab) {
    _gallery.update { current ->
      current.copy(
        tab = tab,
        openFolderId = if (tab == GalleryTab.ALBUMS) current.openFolderId else null,
      )
    }
  }

  fun openAlbum(folderId: String) {
    _gallery.update { it.copy(tab = GalleryTab.ALBUMS, openFolderId = folderId) }
  }

  fun closeAlbum() {
    _gallery.update { it.copy(openFolderId = null) }
  }

  fun openPanel(panel: AppPanel) {
    _gallery.update { it.copy(panel = panel) }
  }

  fun closePanel() {
    _gallery.update { it.copy(panel = null) }
  }

  private fun queryDisplayName(context: Context, uri: Uri): String {
    val raw = try {
      context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { cursor ->
          if (cursor.moveToFirst()) {
            val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (index >= 0 && !cursor.isNull(index)) cursor.getString(index) else null
          } else {
            null
          }
        }
    } catch (_: Throwable) {
      null
    }
    val trimmed = raw?.trim().orEmpty()
    return if (trimmed.isEmpty() || trimmed == "." || trimmed == "..") "file" else trimmed
  }

  private fun needsUnscrubbedConsent(error: FfiException): Boolean = when (error) {
    is FfiException.MediaUnsupported,
    is FfiException.MediaUnsupportedFeature,
    is FfiException.MediaOrientationUnsupported,
    is FfiException.MediaLocationConsentRequired,
    -> true
    else -> false
  }

  private fun consentBody(error: FfiException, fileName: String, mime: String): String {
    val lowerMime = mime.lowercase(Locale.ROOT)
    val lowerName = fileName.lowercase(Locale.ROOT)
    val heic = lowerMime == "image/heic" || lowerMime == "image/heif" || lowerMime == "image/avif" ||
      lowerName.endsWith(".heic") || lowerName.endsWith(".heif") || lowerName.endsWith(".avif")
    val flac = lowerMime == "audio/flac" || lowerName.endsWith(".flac")
    return when {
      heic -> "This file is HEIC, HEIF or AVIF. Durgo cannot remove its metadata in this version. Storing the original keeps everything, including location data that may be embedded in the file."
      flac -> "This file is FLAC. Durgo cannot remove its metadata in this version. Storing the original keeps embedded tags and other metadata, including any location data."
      error is FfiException.MediaUnsupported || error is FfiException.MediaUnsupportedFeature ->
        "This file can't be scrubbed safely in this version. Storing the original keeps everything in the file, including any location data, timestamps and device details."
      else -> "Durgo couldn't remove the metadata from this file. Storing the original keeps everything in the file, including any location data and other metadata."
    }
  }

  private suspend fun askConsent(fileName: String, mime: String, error: FfiException): Boolean {
    val decision = CompletableDeferred<Boolean>()
    pendingConsentDecision = decision
    val prompt = ConsentPrompt(fileName = fileName, body = consentBody(error, fileName, mime))
    withContext(Dispatchers.Main.immediate) {
      _gallery.update { it.copy(pendingConsent = prompt) }
    }
    val accepted = decision.await()
    if (pendingConsentDecision === decision) pendingConsentDecision = null
    withContext(Dispatchers.Main.immediate) {
      _gallery.update { if (it.pendingConsent === prompt) it.copy(pendingConsent = null) else it }
    }
    return accepted
  }

  fun respondConsent(accepted: Boolean) {
    pendingConsentDecision?.complete(accepted)
    pendingConsentDecision = null
    _gallery.update { it.copy(pendingConsent = null) }
  }

  private suspend fun importOne(
    vault: Vault,
    sourcePath: String,
    name: String,
    mime: String,
    token: CancelToken,
    progress: ProgressListener,
  ): FileImport {
    val nameBytes = name.toByteArray(Charsets.UTF_8)
    try {
      val result = vault.importFile(sourcePath, nameBytes, null, ImportPolicy.Scrub, token, progress)
      return FileImport.Imported(result)
    } catch (error: FfiException) {
      if (error is FfiException.Cancelled) return FileImport.Cancelled
      if (!needsUnscrubbedConsent(error)) return FileImport.Failed
      val accepted = askConsent(name, mime, error)
      if (!accepted) return FileImport.Skipped
      if (token.isCancelled()) return FileImport.Cancelled
      return try {
        val result = vault.importFile(
          sourcePath = sourcePath,
          name = nameBytes,
          folderId = null,
          policy = ImportPolicy.PreserveOriginal(
            acceptMetadataWarning = true,
            acceptLocationDataConsent = true,
          ),
          cancel = token,
          progress = progress,
        )
        FileImport.Imported(result)
      } catch (retry: FfiException) {
        if (retry is FfiException.Cancelled) FileImport.Cancelled else FileImport.Failed
      }
    } catch (_: Throwable) {
      return FileImport.Failed
    }
  }

  private fun generateThumbnail(vault: Vault, result: ImportResult, token: CancelToken) {
    val info = try {
      vault.listItems(token).firstOrNull { it.fileId.contentEquals(result.fileId) }
    } catch (_: Throwable) {
      null
    } ?: return
    if (info.kind != MediaKind.IMAGE && info.kind != MediaKind.VIDEO) return
    val chunkBytes = (info.chunkSize.takeIf { it > 0u } ?: (4u * 1024u * 1024u)).toLong()
    val bytes = try {
      when (info.kind) {
        MediaKind.IMAGE -> createImageThumbnail(vault, result.fileId, info.size.toLong(), chunkBytes, token)
        MediaKind.VIDEO -> createVideoThumbnail(vault, result.fileId, info.size.toLong(), chunkBytes, token)
        else -> null
      }
    } catch (_: Throwable) {
      null
    } ?: return
    try {
      vault.setThumbnail(result.fileId, ThumbnailFormat.JPEG, bytes, token)
    } catch (_: Throwable) {
      // A missing thumbnail is valid; import itself already succeeded.
    } finally {
      bytes.fill(0)
    }
  }

  fun importUris(uris: List<Uri>) {
    if (uris.isEmpty()) return
    val vault = activeVault ?: return
    if (_gallery.value.importing) return
    val id = operationId
    val myImport = ++importId
    currentImportRun = myImport
    val token = CancelToken()
    activeImportToken = token
    val context: Context = getApplication()
    _gallery.update {
      it.copy(
        importing = true,
        importIndex = 0,
        importTotal = uris.size,
        importCompleted = 0u,
        importTotalBytes = null,
        pendingConsent = null,
        notice = null,
      )
    }

    scope.launch(Dispatchers.IO) {
      var imported = 0
      var skipped = 0
      var failed = 0
      var cancelled = false
      try {
        for ((index, uri) in uris.withIndex()) {
          if (token.isCancelled() || myImport != importId || id != operationId) {
            cancelled = token.isCancelled()
            break
          }
          withContext(Dispatchers.Main.immediate) {
            if (myImport == importId) {
              _gallery.update { it.copy(importIndex = index + 1, importCompleted = 0u, importTotalBytes = null) }
            }
          }
          val name = queryDisplayName(context, uri)
          val mime = context.contentResolver.getType(uri) ?: ""
          val source = prepareImportSource(context, uri) { token.isCancelled() }
          if (source == null) {
            if (token.isCancelled()) {
              cancelled = true
              break
            }
            failed += 1
            continue
          }
          try {
            val progress = object : ProgressListener {
              override fun onProgress(progress: Progress) {
                if (myImport != importId) return
                scope.launch(Dispatchers.Main.immediate) {
                  if (myImport == importId) {
                    _gallery.update {
                      it.copy(
                        importCompleted = progress.completed,
                        importTotalBytes = progress.total,
                      )
                    }
                  }
                }
              }
            }
            val outcome = try {
              importOne(vault, source.sourcePath, name, mime, token, progress)
            } finally {
              source.close()
            }
            when (outcome) {
              is FileImport.Imported -> {
                imported += 1
                recency.markNewest(bytesToHex(outcome.result.fileId))
                generateThumbnail(vault, outcome.result, token)
              }
              FileImport.Skipped -> skipped += 1
              FileImport.Cancelled -> {
                cancelled = true
              }
              FileImport.Failed -> failed += 1
            }
            if (cancelled) break
          } catch (_: Throwable) {
            source.close()
            failed += 1
          }
        }

        if (token.isCancelled()) cancelled = true
        if (id == operationId && activeVault === vault) {
          val refreshed = loadGalleryItems(vault)
          withContext(Dispatchers.Main.immediate) {
            if (id == operationId && activeVault === vault) {
              if (refreshed != null) {
                _gallery.update { it.copy(items = refreshed) }
              }
            }
          }
        }
      } finally {
        val userCancelled = currentImportRun == 0L && id == operationId && activeVault === vault
        val ownsState = myImport == importId || userCancelled
        if (ownsState) {
          if (currentImportRun == myImport) currentImportRun = 0L
          activeImportToken = null
          pendingConsentDecision = null
          val notice = when {
            cancelled && imported > 0 -> "Import cancelled. $imported already added to your vault."
            cancelled -> "Import cancelled."
            imported > 0 && skipped == 0 && failed == 0 -> "$imported added to your vault."
            imported > 0 -> "$imported added, ${skipped + failed} not added."
            skipped > 0 && failed == 0 -> "Nothing was added."
            failed > 0 && skipped > 0 -> "Couldn't import $failed file${if (failed == 1) "" else "s"}; ${skipped} skipped."
            failed > 0 -> "Couldn't import $failed file${if (failed == 1) "" else "s"}."
            else -> null
          }
          withContext(Dispatchers.Main.immediate) {
            if (myImport == importId || (currentImportRun == 0L && id == operationId && activeVault === vault)) {
              _gallery.update {
                it.copy(
                  importing = false,
                  importIndex = 0,
                  importTotal = 0,
                  importCompleted = 0u,
                  importTotalBytes = null,
                  pendingConsent = null,
                  notice = notice,
                )
              }
            }
          }
        }
      }
    }
  }

  fun cancelImport() {
    if (!_gallery.value.importing) return
    cancelImportInternal()
    _gallery.update {
      it.copy(
        importing = false,
        pendingConsent = null,
        importIndex = 0,
        importTotal = 0,
        importCompleted = 0u,
        importTotalBytes = null,
        notice = "Import cancelled.",
      )
    }
  }

  fun openViewer(item: GalleryItem) {
    val vault = activeVault ?: return
    val id = operationId
    if (item.kind != MediaKind.IMAGE) {
      _gallery.update { it.copy(viewer = ViewerState(item = item, loading = false)) }
      return
    }
    _gallery.update { it.copy(viewer = ViewerState(item = item, loading = true)) }
    scope.launch(Dispatchers.IO) {
      val bitmap = try {
        decodeImageFromVault(
          vault = vault,
          fileId = hexToBytes(item.id),
          size = item.size.toLong(),
          maxDimension = 2048,
          chunkBytes = item.chunkSize.toLong().takeIf { it > 0L } ?: (4L * 1024L * 1024L),
          cancel = null,
        )
      } catch (_: Throwable) {
        null
      }
      withContext(Dispatchers.Main.immediate) {
        if (id == operationId && activeVault === vault && _gallery.value.viewer?.item?.id == item.id) {
          _gallery.update {
            it.copy(
              viewer = it.viewer?.copy(
                image = bitmap?.asImageBitmap(),
                loading = false,
                error = if (bitmap == null) "Couldn't open this photo." else null,
              ),
            )
          }
        }
      }
    }
  }

  fun closeViewer() {
    _gallery.update { it.copy(viewer = null) }
  }

  fun requestDelete(item: GalleryItem) {
    _gallery.update { it.copy(deleteCandidate = item) }
  }

  fun cancelDelete() {
    if (!_gallery.value.deleting) {
      _gallery.update { it.copy(deleteCandidate = null) }
    }
  }

  fun confirmDelete() {
    val item = _gallery.value.deleteCandidate ?: return
    if (_gallery.value.deleting) return
    val vault = activeVault ?: return
    val id = operationId
    _gallery.update { it.copy(deleting = true) }
    scope.launch(Dispatchers.IO) {
      try {
        vault.deleteItem(hexToBytes(item.id), null)
        val refreshed = loadGalleryItems(vault)
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            _gallery.update {
              it.copy(
                items = refreshed ?: it.items.filterNot { existing -> existing.id == item.id },
                viewer = if (it.viewer?.item?.id == item.id) null else it.viewer,
                deleteCandidate = null,
                deleting = false,
                notice = "Deleted from your vault. The original file was not changed.",
              )
            }
          }
        }
      } catch (error: FfiException) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            _gallery.update {
              it.copy(
                deleting = false,
                deleteCandidate = null,
                notice = readableError(error.message, "Couldn't delete this item."),
              )
            }
          }
        }
      } catch (_: Throwable) {
        withContext(Dispatchers.Main.immediate) {
          if (id == operationId) {
            _gallery.update {
              it.copy(
                deleting = false,
                deleteCandidate = null,
                notice = "Couldn't delete this item.",
              )
            }
          }
        }
      }
    }
  }

  // ── Player ─────────────────────────────────────────────────────────

  fun openPlayer(item: GalleryItem) {
    val vault = activeVault ?: return
    val id = operationId
    closePlayer()
    startPlayback(item, vault, id, preferSoftwareDecoder = false, softwareRetryUsed = false)
  }

  /**
   * Builds and starts one ExoPlayer over the encrypted range [VaultDataSource].
   * The first attempt prefers hardware decoders; if the renderer reports a
   * decoder error (the API 37 emulator's goldfish H264 codec is one example),
   * the listener releases this player and retries exactly once with software
   * decoders. A second failure is surfaced to the UI.
   */
  private fun startPlayback(
    item: GalleryItem,
    vault: Vault,
    id: Long,
    preferSoftwareDecoder: Boolean,
    softwareRetryUsed: Boolean,
  ) {
    // ExoPlayer must be created and accessed on the main thread.
    scope.launch(Dispatchers.Main.immediate) {
      if (id != operationId || activeVault !== vault) return@launch
      try {
        val dataSourceFactory = VaultDataSourceFactory(
          vault = vault,
          fileId = hexToBytes(item.id),
          size = item.size.toLong(),
        )
        val mediaSourceFactory =
          androidx.media3.exoplayer.source.DefaultMediaSourceFactory(dataSourceFactory)
        val renderersFactory =
          androidx.media3.exoplayer.DefaultRenderersFactory(getApplication())
            .setEnableDecoderFallback(true)
        if (preferSoftwareDecoder) {
          renderersFactory.setMediaCodecSelector(
            androidx.media3.exoplayer.mediacodec.MediaCodecSelector.PREFER_SOFTWARE,
          )
        }
        val exoPlayer = ExoPlayer.Builder(getApplication(), renderersFactory)
          .setMediaSourceFactory(mediaSourceFactory)
          .build()
        exoPlayer.setMediaItem(MediaItem.fromUri("durgo-vault://item/${item.id}"))
        exoPlayer.addListener(object : Player.Listener {
          override fun onIsPlayingChanged(isPlaying: Boolean) {
            if (id != operationId || activeVault !== vault) return
            _playerState.value =
              if (isPlaying) PlayerState.Playing(item) else PlayerState.Paused(item)
          }

          override fun onPlayerError(error: PlaybackException) {
            if (id != operationId || activeVault !== vault) return
            if (!softwareRetryUsed) {
              // Release the broken hardware-decoder player and retry once with
              // software codecs; do not flash the error screen.
              val broken = _player
              if (broken === exoPlayer) _player = null
              try {
                broken?.release()
              } catch (_: Throwable) {
                // Release best-effort.
              }
              startPlayback(
                item,
                vault,
                id,
                preferSoftwareDecoder = true,
                softwareRetryUsed = true,
              )
            } else {
              _playerState.value = PlayerState.Error(
                message = "Couldn't play this file. It may be damaged or in an unsupported format.",
              )
            }
          }
        })
        exoPlayer.prepare()
        exoPlayer.playWhenReady = true
        _player = exoPlayer
        _playerState.value = PlayerState.Playing(item)
      } catch (_: Throwable) {
        if (id == operationId) {
          _playerState.value = PlayerState.Error(message = "Could not start playback.")
        }
      }
    }
  }

  fun closePlayer() {
    _player?.let { exoPlayer ->
      exoPlayer.playWhenReady = false
      exoPlayer.release()
      _player = null
    }
    _playerState.value = PlayerState.Idle
  }

  fun playPause() {
    val exoPlayer = _player ?: return
    exoPlayer.playWhenReady = !exoPlayer.playWhenReady
  }

  fun seekTo(positionMs: Long) {
    _player?.seekTo(positionMs.coerceAtLeast(0L))
  }

  /** Release the player and reset state when locking the vault. */
  private fun stopPlayer() {
    closePlayer()
  }

  // ── Backup: export, verify and restore ─────────────────────────────────

  fun cancelBackup() {
    backupToken?.cancel()
  }

  fun clearBackupResult() {
    _backup.update { BackupUiState() }
  }

  private fun backupProgressListener(): ProgressListener = object : ProgressListener {
    override fun onProgress(progress: Progress) {
      _backup.update {
        it.copy(completed = progress.completed, total = progress.total ?: it.total)
      }
    }
  }

  fun exportBackup(format: BackupFormatChoice, destination: Uri, partSizeBytes: Long?) {
    val vault = activeVault ?: return
    if (_backup.value.busy) return
    val token = CancelToken()
    backupToken = token
    _backup.value = BackupUiState(
      busy = true,
      busyKind = BackupBusyKind.EXPORT,
      headline = "Preparing encrypted backup…",
    )
    val app = getApplication<Application>()
    val id = operationId
    scope.launch(Dispatchers.IO) {
      val stageDir = File(BackupStorage.stagingRoot(app), "export-${System.currentTimeMillis()}")
      var finalState: BackupUiState? = null
      try {
        stageDir.mkdirs()
        val (ffiFormat, ffiDestination) = when (format) {
          BackupFormatChoice.ARCHIVE ->
            BundleFormat.ARCHIVE to File(stageDir, "durgo-backup.drg").absolutePath
          BackupFormatChoice.FOLDER ->
            BundleFormat.FOLDER to File(stageDir, "DurgoVault-folder").absolutePath
          BackupFormatChoice.PARTS ->
            BundleFormat.PARTS to File(stageDir, "DurgoVault-parts").absolutePath
        }
        val result = vault.exportBundle(
          destinationPath = ffiDestination,
          format = ffiFormat,
          partSize = if (format == BackupFormatChoice.PARTS) partSizeBytes?.toULong() else null,
          cancel = token,
          progress = backupProgressListener(),
        )
        if (token.isCancelled()) throw BackupCancelled()

        _backup.update { it.copy(headline = "Copying backup to the location you chose…", total = null) }
        when (format) {
          BackupFormatChoice.ARCHIVE -> BackupStorage.copyFileToDocument(
            app, File(ffiDestination), destination,
          )
          BackupFormatChoice.FOLDER, BackupFormatChoice.PARTS ->
            BackupStorage.copyDirToTree(app, File(ffiDestination), destination)
        }
        finalState = BackupUiState(
          result = "Backup saved (${result.blobCount} blobs, ${formatBackupSize(result.blobBytes)}). " +
            "Keep a copy outside this phone — for example on encrypted external storage or a computer.",
        )
      } catch (_: BackupCancelled) {
        finalState = BackupUiState(error = "Backup cancelled.")
      } catch (error: FfiException) {
        finalState = BackupUiState(error = backupErrorMessage(error, "Couldn't create the backup."))
      } catch (_: Throwable) {
        finalState = BackupUiState(error = "Couldn't save the backup at the selected location.")
      } finally {
        BackupStorage.deleteQuietly(stageDir)
        backupToken = null
        if (id == operationId) finalState?.let { _backup.value = it }
      }
    }
  }

  fun quickVerify(source: BackupSource) {
    if (_backup.value.busy) return
    val token = CancelToken()
    backupToken = token
    _backup.value = BackupUiState(busy = true, busyKind = BackupBusyKind.QUICK_VERIFY, headline = "Checking structure…")
    val app = getApplication<Application>()
    scope.launch(Dispatchers.IO) {
      var stageDir: File? = null
      var finalState: BackupUiState? = null
      try {
        val ffiSource = buildFfiSource(app, source, token) { dir -> stageDir = dir }
        val result = verifyBundleQuick(ffiSource, token)
        finalState = BackupUiState(
          quickResult = "Quick check passed for ${result.kind}. ${result.label}",
        )
      } catch (error: FfiException) {
        finalState = BackupUiState(error = backupErrorMessage(error, "Quick check failed; the backup may be damaged."))
      } catch (_: Throwable) {
        finalState = BackupUiState(error = "Couldn't read that backup.")
      } finally {
        BackupStorage.deleteQuietly(stageDir)
        backupToken = null
        finalState?.let { _backup.value = it }
      }
    }
  }

  fun fullVerify(source: BackupSource, credentialSecret: String, useRecovery: Boolean) {
    if (_backup.value.busy) return
    val token = CancelToken()
    backupToken = token
    _backup.value = BackupUiState(busy = true, busyKind = BackupBusyKind.FULL_VERIFY, headline = "Decrypting and authenticating…")
    val app = getApplication<Application>()
    scope.launch(Dispatchers.IO) {
      var stageDir: File? = null
      var finalState: BackupUiState? = null
      try {
        val ffiSource = buildFfiSource(app, source, token) { dir -> stageDir = dir }
        val credential = buildCredential(credentialSecret, useRecovery)
        val result = verifyBundleFull(ffiSource, credential, token, backupProgressListener())
        finalState = BackupUiState(
          fullResult = "Verified: ${result.items} items, ${result.folders} folders, " +
            "${result.blobs} blobs, generation ${result.generation}. " +
            if (result.readOnly) "This backup is read-only on this app version." else "All checks passed.",
        )
      } catch (error: FfiException) {
        finalState = BackupUiState(error = backupErrorMessage(error, "Full verification failed."))
      } catch (_: Throwable) {
        finalState = BackupUiState(error = "Couldn't verify that backup.")
      } finally {
        BackupStorage.deleteQuietly(stageDir)
        backupToken = null
        finalState?.let { _backup.value = it }
      }
    }
  }

  /** Restore from the welcome screen when no vault is open. */
  fun restoreFresh(source: BackupSource, credentialSecret: String, useRecovery: Boolean) {
    if (_backup.value.busy) return
    _welcomeRestore.value = true
    performRestore(source, credentialSecret, useRecovery, replaceExisting = false)
  }

  /**
   * Restore from the Backup panel. The selected backup is fully imported into
   * staging first; the current vault is only replaced once the new vault has
   * passed authentication and been written completely. A wrong password,
   * damaged selection or missing part leaves the current vault untouched.
   */
  fun restoreWipeAndReplace(source: BackupSource, credentialSecret: String, useRecovery: Boolean) {
    if (_backup.value.busy) return
    performRestore(source, credentialSecret, useRecovery, replaceExisting = true)
  }

  private fun performRestore(
    source: BackupSource,
    credentialSecret: String,
    useRecovery: Boolean,
    replaceExisting: Boolean,
  ) {
    val token = CancelToken()
    backupToken = token
    _backup.value = BackupUiState(busy = true, busyKind = BackupBusyKind.RESTORE, headline = "Restoring encrypted backup…")
    val app = getApplication<Application>()
    scope.launch(Dispatchers.IO) {
      var stageDir: File? = null
      var finalState: BackupUiState? = null
      var sessionReleased = false
      try {
        if (!replaceExisting && vaultDir.exists()) {
          throw IllegalStateException("a vault already exists")
        }
        val ffiSource = buildFfiSource(app, source, token) { dir -> stageDir = dir }
        val stage = stageDir ?: throw IOException("restore staging unavailable")
        val destination = if (replaceExisting) File(stage, "restored-vault") else vaultDir
        val credential = buildCredential(credentialSecret, useRecovery)
        val result = importBundle(
          destinationPath = destination.absolutePath,
          source = ffiSource,
          credential = credential,
          cancel = token,
          progress = backupProgressListener(),
        )
        if (token.isCancelled()) throw BackupCancelled()
        if (replaceExisting) {
          withContext(Dispatchers.Main.immediate) {
            cancelInflight()
            stopPlayer()
            lockActiveVault()
          }
          sessionReleased = true
          installRestoredVault(destination)
          GalleryRecencyStore(app).clear()
        }
        BackupStorage.deleteQuietly(stageDir)
        stageDir = null
        withContext(Dispatchers.Main.immediate) {
          clearGallery()
          _welcomeRestore.value = false
          activeVault = null
          _screen.value = AppScreen.Unlock(
            info = "Backup restored. Unlock it with the backup's password.",
          )
          _backup.value = BackupUiState(
            restoreSucceeded = true,
            result = "Restored ${result.items} items, ${result.folders} folders and " +
              "${result.blobs} blobs. Unlock with the backup's password or recovery words.",
          )
        }
      } catch (_: BackupCancelled) {
        finalState = BackupUiState(error = "Restore cancelled. The current vault was not changed.")
      } catch (error: FfiException) {
        finalState = BackupUiState(error = backupErrorMessage(error, "Restore failed."))
      } catch (_: Throwable) {
        finalState = BackupUiState(error = "Restore failed. The current vault was not changed.")
      } finally {
        BackupStorage.deleteQuietly(stageDir)
        backupToken = null
        withContext(Dispatchers.Main.immediate) {
          val failure = finalState
          if (sessionReleased && failure != null) {
            clearGallery()
            _screen.value = if (vaultDir.exists()) {
              AppScreen.Unlock(
                error = (failure.error ?: "Restore failed.") + " The previous vault is still on this device.",
              )
            } else {
              AppScreen.Create(
                error = (failure.error ?: "Restore failed.") + " No vault remains on this device; restore again from a backup.",
                vaultExists = false,
              )
            }
          }
          failure?.let { _backup.value = it }
        }
      }
    }
  }

  /** Swap a fully imported vault into place without destroying the old one on failure. */
  private fun installRestoredVault(importedVault: File) {
    val previous = File(vaultDir.parentFile, "vault-previous-${System.currentTimeMillis()}")
    val hadPrevious = vaultDir.exists()
    if (hadPrevious && !vaultDir.renameTo(previous)) {
      throw IOException("cannot move the current vault aside")
    }
    if (!importedVault.renameTo(vaultDir)) {
      if (hadPrevious && previous.exists() && !vaultDir.exists()) {
        previous.renameTo(vaultDir)
      }
      throw IOException("cannot install the restored vault")
    }
    if (hadPrevious) BackupStorage.deleteQuietly(previous)
  }

  private class BackupCancelled : Exception()

  private fun buildCredential(secret: String, useRecovery: Boolean): VaultCredential =
    if (useRecovery) {
      VaultCredential.RecoveryKey(secret.trim().lowercase().toByteArray(Charsets.UTF_8))
    } else {
      VaultCredential.Passphrase(secret.toByteArray(Charsets.UTF_8))
    }

  private suspend fun buildFfiSource(
    app: Application,
    source: BackupSource,
    token: CancelToken,
    assignStage: (File?) -> Unit,
  ): BundleSourceInput {
    val stageDir = File(BackupStorage.stagingRoot(app), "source-${System.currentTimeMillis()}")
    stageDir.mkdirs()
    assignStage(stageDir)
    return when (source) {
      is BackupSource.Archive -> {
        val file = BackupStorage.stageArchive(app, source.uri, stageDir)
        BundleSourceInput.ArchivePath(file.absolutePath)
      }
      is BackupSource.FolderTree -> {
        val folder = BackupStorage.stageFolderTree(app, source.treeUri, stageDir)
        BundleSourceInput.Folder(folder.absolutePath)
      }
      is BackupSource.Parts -> {
        // The FFI accepts explicitly selected part bytes; no sibling scan.
        BundleSourceInput.SelectedParts(BackupStorage.readParts(app, source.uris))
      }
    }.also { if (token.isCancelled()) throw BackupCancelled() }
  }

  private fun formatBackupSize(bytes: ULong): String {
    val value = bytes.toDouble()
    return when {
      bytes < 1024u -> "$bytes B"
      value < 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f KB", value / 1024.0)
      value < 1024.0 * 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f MB", value / (1024.0 * 1024.0))
      else -> String.format(Locale.US, "%.2f GB", value / (1024.0 * 1024.0 * 1024.0))
    }
  }

  private fun backupErrorMessage(error: FfiException, fallback: String): String = when (error) {
    is FfiException.DamagedBundlePart,
    is FfiException.InvalidPartSelection,
    -> "The selected split-part files are incomplete or damaged. Select every part of the same backup."
    is FfiException.WrongCredentialOrDamagedHeader,
    is FfiException.HeaderIntegrity,
    is FfiException.MalformedBundle,
    -> "The backup is incomplete, damaged, or the password/recovery words are wrong."
    is FfiException.Cancelled -> "The operation was cancelled."
    else -> readableError(error.message, fallback)
  }

  // ── Security: change password and rotate recovery words ────────────────

  fun clearSecurityNotice() {
    _security.update { it.copy(error = null, passwordChanged = false, recoveryDone = false) }
  }

  fun changePassword(currentPassword: String, newPassword: String, confirmPassword: String) {
    val vault = activeVault ?: return
    if (_security.value.busy) return
    val validation = when {
      currentPassword.isEmpty() -> "Enter your current password."
      newPassword.codePointCount(0, newPassword.length) < 12 ->
        "The new password needs at least 12 characters."
      newPassword != confirmPassword -> "The new passwords do not match."
      newPassword.toByteArray(Charsets.UTF_8).size > 4096 -> "That password is too long."
      else -> null
    }
    if (validation != null) {
      _security.value = SecurityUiState(error = validation)
      return
    }
    val currentBytes = currentPassword.toByteArray(Charsets.UTF_8)
    val newBytes = newPassword.toByteArray(Charsets.UTF_8)
    val token = CancelToken()
    activeToken = token
    _security.value = SecurityUiState(busy = true)
    scope.launch(Dispatchers.IO) {
      try {
        vault.changePassphrase(currentBytes, newBytes, token)
        withContext(Dispatchers.Main.immediate) {
          activeToken = null
          _security.value = SecurityUiState(passwordChanged = true)
        }
      } catch (error: FfiException) {
        withContext(Dispatchers.Main.immediate) {
          activeToken = null
          _security.value = SecurityUiState(
            error = when (error) {
              is FfiException.WrongCredentialOrDamagedHeader -> "Your current password is incorrect."
              is FfiException.Cancelled -> "Password change cancelled."
              else -> readableError(error.message, "Couldn't change the password.")
            },
          )
        }
      } catch (_: Throwable) {
        withContext(Dispatchers.Main.immediate) {
          activeToken = null
          _security.value = SecurityUiState(error = "Couldn't change the password.")
        }
      } finally {
        currentBytes.fill(0)
        newBytes.fill(0)
      }
    }
  }

  fun startRecoveryRotation(currentPassword: String) {
    val vault = activeVault ?: return
    if (_security.value.busy) return
    if (currentPassword.isEmpty()) {
      _security.value = SecurityUiState(error = "Enter your current password to authorize this.")
      return
    }
    val currentBytes = currentPassword.toByteArray(Charsets.UTF_8)
    val token = CancelToken()
    activeToken = token
    _security.value = SecurityUiState(busy = true)

    val confirmer = object : RecoveryConfirmer {
      override fun confirmRecoveryKey(mnemonic: ByteArray): Boolean {
        val decoded = mnemonic.toString(Charsets.UTF_8)
        mnemonic.fill(0)
        val words = decoded.split(Regex("\\s+")).filter { it.isNotBlank() }
        val decision = CompletableDeferred<Boolean>()
        pendingRecoveryRotation = decision
        scope.launch(Dispatchers.Main.immediate) {
          _security.value = SecurityUiState(busy = true, recoveryWords = words)
        }
        return runBlocking { decision.await() }
      }
    }

    scope.launch(Dispatchers.IO) {
      try {
        vault.rotateRecoveryKey(
          credential = VaultCredential.Passphrase(currentBytes),
          confirmer = confirmer,
          cancel = token,
        )
        withContext(Dispatchers.Main.immediate) {
          pendingRecoveryRotation = null
          activeToken = null
          _security.value = SecurityUiState(recoveryDone = true)
        }
      } catch (error: FfiException) {
        withContext(Dispatchers.Main.immediate) {
          pendingRecoveryRotation = null
          activeToken = null
          _security.value = SecurityUiState(
            error = when (error) {
              is FfiException.WrongCredentialOrDamagedHeader -> "Your current password is incorrect."
              is FfiException.Cancelled -> "Recovery replacement cancelled."
              else -> readableError(error.message, "Couldn't replace the recovery words.")
            },
          )
        }
      } catch (_: Throwable) {
        withContext(Dispatchers.Main.immediate) {
          pendingRecoveryRotation = null
          activeToken = null
          _security.value = SecurityUiState(error = "Couldn't replace the recovery words.")
        }
      } finally {
        currentBytes.fill(0)
      }
    }
  }

  fun confirmRecoveryRotation() {
    pendingRecoveryRotation?.complete(true)
    pendingRecoveryRotation = null
  }

  fun cancelRecoveryRotation() {
    pendingRecoveryRotation?.complete(false)
    pendingRecoveryRotation = null
    activeToken?.cancel()
    _security.value = SecurityUiState(error = "Recovery replacement cancelled.")
  }

  override fun onCleared() {
    cancelInflight()
    clearGallery()
    stopPlayer()
    lockActiveVault()
    scope.cancel()
    super.onCleared()
  }
}
