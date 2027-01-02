package com.yourdomain.durgo

import android.app.Application
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A process kill/crash can leave staging files behind. The ViewModel startup
 * sweep must remove stale import inputs and backup staging directories.
 */
@RunWith(AndroidJUnit4::class)
class StagingCleanupTest {
  private val app: Application = ApplicationProvider.getApplicationContext()

  @After
  fun tearDown() {
    File(app.cacheDir, "durgo-import-stale.tmp").delete()
    BackupStorage.stagingRoot(app).deleteRecursively()
    File(app.filesDir, "vault").deleteRecursively()
  }

  @Test
  fun startup_removesStaleImportAndBackupStaging() {
    // Simulate a stale original-input staging file from a killed import.
    val staleImport = File(app.cacheDir, "durgo-import-stale.tmp").apply { writeText("partial original") }
    assertTrue(staleImport.exists())

    // Simulate stale encrypted bundle staging from killed export/verify/restore.
    val root = BackupStorage.stagingRoot(app)
    val staleExport = File(root, "export-old").apply { mkdirs() }
    File(staleExport, "durgo-backup.drg").writeText("ciphertext")
    val staleSource = File(root, "source-old").apply { mkdirs() }
    File(staleSource, "source-archive.drg").writeText("ciphertext")
    assertTrue(staleExport.exists() && staleSource.exists())

    // Constructing the ViewModel runs the same init sweep as a normal app start.
    DurgoViewModel(app)

    assertFalse("stale import staging must be removed", staleImport.exists())
    val remaining = root.listFiles()?.toList().orEmpty()
    assertTrue("stale backup staging must be removed, found $remaining", remaining.isEmpty())
  }

  @Test
  fun failedBackupOperation_removesItsStagingDirectory() {
    // A picked document that is not a bundle makes quick verify fail after
    // the source has been staged, exercising the operation's `finally` sweep.
    val badFile = File(app.cacheDir, "not-a-backup.drg").apply { writeText("not a durgo bundle") }
    try {
      val vm = DurgoViewModel(app)
      vm.quickVerify(BackupSource.Archive(Uri.fromFile(badFile)))
      val deadline = System.currentTimeMillis() + 30_000
      while (System.currentTimeMillis() < deadline) {
        val state = vm.backup.value
        if (!state.busy && state.error != null) break
        Thread.sleep(40)
      }
      assertNotNull("expected quick verify to fail", vm.backup.value.error)
      val remaining = BackupStorage.stagingRoot(app).listFiles()?.toList().orEmpty()
      assertTrue("failed operation left staging behind: $remaining", remaining.isEmpty())
    } finally {
      badFile.delete()
    }
  }
}
