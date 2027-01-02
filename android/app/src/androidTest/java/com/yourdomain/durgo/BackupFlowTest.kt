package com.yourdomain.durgo

import android.app.Application
import android.net.Uri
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
import uniffi.vault_ffi.BundleFormat
import uniffi.vault_ffi.ImportPolicy
import uniffi.vault_ffi.RecoveryConfirmer
import uniffi.vault_ffi.createVault
import uniffi.vault_ffi.unlockWithPassphrase

@RunWith(AndroidJUnit4::class)
class BackupFlowTest {
  private val password = "backup-flow-correct-horse-2026"
  private lateinit var app: Application
  private lateinit var vaultDir: File
  private var viewModel: DurgoViewModel? = null

  @Before
  fun setUp() {
    app = ApplicationProvider.getApplicationContext()
    vaultDir = File(app.filesDir, "vault")
    vaultDir.deleteRecursively()
    val confirmer = object : RecoveryConfirmer {
      override fun confirmRecoveryKey(mnemonic: ByteArray) = true
    }
    val vault = createVault(
      destinationPath = vaultDir.absolutePath,
      passphrase = password.toByteArray(),
      confirmer = confirmer,
      cancel = null,
      progress = null,
    )
    val input = File(app.cacheDir, "backup-flow-input.txt").apply { writeText("backup round trip data") }
    vault.importFile(
      sourcePath = input.absolutePath,
      name = "note.txt".toByteArray(),
      folderId = null,
      policy = ImportPolicy.PreserveOriginal(
        acceptMetadataWarning = true,
        acceptLocationDataConsent = true,
      ),
      cancel = null,
      progress = null,
    )
    vault.lock()
    input.delete()
  }

  @After
  fun tearDown() {
    try { viewModel?.lockVault() } catch (_: Throwable) {}
    vaultDir.deleteRecursively()
    File(app.cacheDir, "backup-flow-parts").deleteRecursively()
  }

  private fun waitUntil(timeoutMs: Long = 60_000, condition: () -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (System.currentTimeMillis() < deadline) {
      if (condition()) return
      Thread.sleep(40)
    }
    throw AssertionError("timed out: backup=${viewModel?.backup?.value}")
  }

  @Test
  fun export_verify_wipeAndRestore_roundTrip() {
    val vm = DurgoViewModel(app)
    viewModel = vm

    vm.onUnlockPasswordChanged(password)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }
    waitUntil { vm.gallery.value.items.size == 1 }

    val backupFile = File(app.cacheDir, "roundtrip.drg")
    backupFile.delete()
    val backupUri = Uri.fromFile(backupFile)

    vm.exportBackup(BackupFormatChoice.ARCHIVE, backupUri, null)
    waitUntil {
      val s = vm.backup.value
      !s.busy && (s.result != null || s.error != null)
    }
    val exported = vm.backup.value
    assertNotNull("export failed: ${exported.error}", exported.result)
    assertTrue(backupFile.exists() && backupFile.length() > 100L)

    vm.quickVerify(BackupSource.Archive(backupUri))
    waitUntil { !vm.backup.value.busy && vm.backup.value.quickResult != null }
    assertTrue(vm.backup.value.quickResult!!.contains("Quick check passed"))

    vm.fullVerify(BackupSource.Archive(backupUri), password, false)
    waitUntil { !vm.backup.value.busy && vm.backup.value.fullResult != null }
    assertTrue(vm.backup.value.fullResult!!.contains("Verified"))

    // Wipe the current vault and restore from the archive.
    vm.restoreWipeAndReplace(BackupSource.Archive(backupUri), password, false)
    waitUntil(timeoutMs = 90_000) { vm.backup.value.restoreSucceeded }
    assertTrue(vaultDir.exists())

    // Unlock the restored vault and confirm the item survived.
    vm.onUnlockPasswordChanged(password)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }
    waitUntil { vm.gallery.value.items.size == 1 }
    assertEquals("note.txt", vm.gallery.value.items.first().name)
  }
  @Test
  fun incompletePartsRestore_leavesCurrentVaultIntact() {
    val big = File(app.cacheDir, "backup-flow-big.bin")
    File(app.cacheDir, "backup-flow-parts").deleteRecursively()
    val partsRoot = File(app.cacheDir, "backup-flow-parts/parts")
    partsRoot.parentFile?.mkdirs()
    val vault = unlockWithPassphrase(
      vaultDir = vaultDir.absolutePath,
      passphrase = password.toByteArray(),
      allowHighMemoryKdf = false,
      cancel = null,
      progress = null,
    )
    try {
      big.writeBytes(ByteArray(1_200_000) { (it % 251).toByte() })
      vault.importFile(
        sourcePath = big.absolutePath,
        name = "big.bin".toByteArray(),
        folderId = null,
        policy = ImportPolicy.PreserveOriginal(
          acceptMetadataWarning = true,
          acceptLocationDataConsent = true,
        ),
        cancel = null,
        progress = null,
      )
      vault.exportBundle(
        destinationPath = partsRoot.absolutePath,
        format = BundleFormat.PARTS,
        partSize = 1_048_576.toULong(),
        cancel = null,
        progress = null,
      )
    } finally {
      vault.lock()
      big.delete()
    }
    val parts = partsRoot.listFiles()!!.filter { it.isFile }.sortedBy { it.name }
    assertTrue("expected at least two split parts, got ${parts.size}", parts.size >= 2)

    val vm = DurgoViewModel(app)
    viewModel = vm
    vm.onUnlockPasswordChanged(password)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }
    waitUntil { vm.gallery.value.items.size == 2 }
    val headerBefore = File(vaultDir, "header.drg").readBytes()

    vm.restoreWipeAndReplace(BackupSource.Parts(parts.take(1).map { Uri.fromFile(it) }), password, false)
    waitUntil(timeoutMs = 90_000) {
      val state = vm.backup.value
      !state.busy && (state.error != null || state.restoreSucceeded)
    }
    val state = vm.backup.value
    assertNotNull("incomplete parts should be rejected", state.error)
    assertTrue(state.error!!.contains("split-part", ignoreCase = true))
    assertTrue(vm.screen.value is AppScreen.Unlocked)
    assertTrue(vaultDir.exists())
    assertTrue(headerBefore.contentEquals(File(vaultDir, "header.drg").readBytes()))

    // The existing vault and its items must still open normally.
    vm.lockVault()
    vm.onUnlockPasswordChanged(password)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }
    waitUntil { vm.gallery.value.items.size == 2 }
    assertTrue(vm.gallery.value.items.any { it.name == "big.bin" })
  }

}
