package com.yourdomain.durgo

import android.app.Application
import android.net.Uri
import androidx.media3.datasource.DataSpec
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.yourdomain.durgo.AppScreen
import com.yourdomain.durgo.DurgoViewModel
import java.io.ByteArrayOutputStream
import java.io.File
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.vault_ffi.FfiException
import uniffi.vault_ffi.ImportPolicy
import uniffi.vault_ffi.MediaKind
import uniffi.vault_ffi.RecoveryConfirmer
import uniffi.vault_ffi.Vault
import uniffi.vault_ffi.createVault

/**
 * Covers Phase 5 playback: the Media3 [VaultDataSource] must serve exact
 * authenticated [uniffi.vault_ffi.Vault.readRange] bytes (including seeks and
 * chunk-window boundaries), and locking the vault must stop further reads and
 * release the player. No HTTP server or decrypted file is involved.
 */
@RunWith(AndroidJUnit4::class)
class PlaybackDataSourceTest {

  private val password = "playback-test-correct-horse-2026"

  private lateinit var app: Application
  private lateinit var vaultDir: File
  private var vault: Vault? = null
  private var viewModel: DurgoViewModel? = null

  @Before
  fun setUp() {
    app = ApplicationProvider.getApplicationContext()
    vaultDir = File(app.filesDir, "vault")
    vaultDir.deleteRecursively()
  }

  @After
  fun tearDown() {
    try {
      InstrumentationRegistry.getInstrumentation().runOnMainSync {
        viewModel?.lockVault()
      }
    } catch (_: Throwable) {
      // Best-effort cleanup.
    }
    try {
      vault?.lock()
    } catch (_: Throwable) {
      // Already locked.
    }
    vault = null
    viewModel = null
    vaultDir.deleteRecursively()
  }

  private fun waitUntil(timeoutMs: Long = 60_000, condition: () -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (System.currentTimeMillis() < deadline) {
      if (condition()) return
      Thread.sleep(50)
    }
    throw AssertionError("Timed out waiting for condition")
  }

  private fun copyAsset(assetPath: String, destName: String): File {
    val target = File(app.cacheDir, destName)
    val testContext = InstrumentationRegistry.getInstrumentation().context
    testContext.assets.open(assetPath).use { input ->
      target.outputStream().use { output -> input.copyTo(output, 64 * 1024) }
    }
    target.deleteOnExit()
    return target
  }

  private fun createAndImport(): Pair<Vault, List<uniffi.vault_ffi.ItemInfo>> {
    val confirmer = object : RecoveryConfirmer {
      override fun confirmRecoveryKey(mnemonic: ByteArray): Boolean = true
    }
    val created = createVault(
      destinationPath = vaultDir.absolutePath,
      passphrase = password.toByteArray(),
      confirmer = confirmer,
      cancel = null,
      progress = null,
    )
    vault = created

    val videoFile = copyAsset("playback/clip.mp4", "pb-clip.mp4")
    created.importFile(
      sourcePath = videoFile.absolutePath,
      name = "clip.mp4".toByteArray(),
      folderId = null,
      policy = ImportPolicy.Scrub,
      cancel = null,
      progress = null,
    )
    videoFile.delete()

    val audioFile = copyAsset("playback/tone.mp3", "pb-tone.mp3")
    created.importFile(
      sourcePath = audioFile.absolutePath,
      name = "tone.mp3".toByteArray(),
      folderId = null,
      policy = ImportPolicy.Scrub,
      cancel = null,
      progress = null,
    )
    audioFile.delete()

    val items = created.listItems(null)
    assertEquals(2, items.size)
    return created to items
  }

  private fun readAll(dataSource: VaultDataSource, bufferSize: Int = 4096): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(bufferSize)
    while (true) {
      val read = dataSource.read(buffer, 0, buffer.size)
      if (read == -1) break
      out.write(buffer, 0, read)
    }
    return out.toByteArray()
  }

  @Test
  fun dataSource_readsFullRange_seeksAndCrossesChunkWindows() {
    val (opened, items) = createAndImport()
    val video = items.first { it.kind == MediaKind.VIDEO }
    val fileId = video.fileId
    val size = video.size.toLong()
    assertTrue(size > 0L)

    // Full sequential read through a deliberately small chunk window so the
    // DataSource exercises multiple readRange windows.
    val full = VaultDataSource(opened, fileId, size, chunkBytes = 4096L, cancel = null)
    val openedLength = full.open(DataSpec.Builder().setUri(Uri.EMPTY).build())
    assertEquals(size, openedLength)
    val streamed = readAll(full)
    assertEquals(size, streamed.size.toLong())
    val expectedFull = opened.readRange(fileId, 0u, video.size, null)
    assertArrayEquals(expectedFull, streamed)
    full.close()

    // Seek to one third of the file and read the remainder.
    val offset = size / 3
    val seeked = VaultDataSource(opened, fileId, size, chunkBytes = 4096L, cancel = null)
    val seekLength = seeked.open(
      DataSpec.Builder().setUri(Uri.EMPTY).setPosition(offset).build(),
    )
    assertEquals(size - offset, seekLength)
    val seekedBytes = readAll(seeked)
    assertEquals(size - offset, seekedBytes.size.toLong())
    val expectedTail = opened.readRange(
      fileId,
      offset.toULong(),
      (size - offset).toULong(),
      null,
    )
    assertArrayEquals(expectedTail, seekedBytes)
    seeked.close()

    // A mid-window read after a small seek returns the exact bytes.
    val midOffset = size / 2
    val mid = VaultDataSource(opened, fileId, size, chunkBytes = 8192L, cancel = null)
    mid.open(DataSpec.Builder().setUri(Uri.EMPTY).setPosition(midOffset).build())
    val midBuffer = ByteArray(37)
    val midRead = mid.read(midBuffer, 0, midBuffer.size)
    assertEquals(37, midRead)
    val expectedMid = opened.readRange(fileId, midOffset.toULong(), 37u, null)
    assertArrayEquals(expectedMid, midBuffer)
    mid.close()
  }

  @Test
  fun exoPlayer_preparesPlaysAndSeeks_overRangeSource() {
    val (opened, items) = createAndImport()
    val instrumentation = InstrumentationRegistry.getInstrumentation()

    fun playItem(item: uniffi.vault_ffi.ItemInfo, seek: Boolean) {
      val factory = VaultDataSourceFactory(
        vault = opened,
        fileId = item.fileId,
        size = item.size.toLong(),
      )
      val mediaSourceFactory =
        androidx.media3.exoplayer.source.DefaultMediaSourceFactory(factory)
      // The API 37 emulator's goldfish H264 codec is denied memfd BufferPool
      // sharing by SELinux; prefer the in-process software codecs for the
      // on-device test. Production keeps the default selector for real devices.
      val renderersFactory = androidx.media3.exoplayer.DefaultRenderersFactory(app)
        .setMediaCodecSelector(
          androidx.media3.exoplayer.mediacodec.MediaCodecSelector.PREFER_SOFTWARE,
        )
      var player: androidx.media3.exoplayer.ExoPlayer? = null
      instrumentation.runOnMainSync {
        player = androidx.media3.exoplayer.ExoPlayer.Builder(app, renderersFactory)
          .setMediaSourceFactory(mediaSourceFactory)
          .build()
      }
      val exo = player!!
      instrumentation.runOnMainSync {
        exo.setMediaItem(androidx.media3.common.MediaItem.fromUri("durgo-vault://test/${item.name}"))
        exo.prepare()
        exo.playWhenReady = true
      }
      try {
        waitUntil(timeoutMs = 45_000) {
          var state = androidx.media3.common.Player.STATE_IDLE
          instrumentation.runOnMainSync { state = exo.playbackState }
          state == androidx.media3.common.Player.STATE_READY
        }
        var duration = 0L
        instrumentation.runOnMainSync { duration = exo.duration }
        assertTrue("expected known duration, got $duration", duration > 500L)

        // Position must advance while playing through read_range.
        waitUntil(timeoutMs = 15_000) {
          var pos = 0L
          instrumentation.runOnMainSync { pos = exo.currentPosition }
          pos > 120L
        }

        if (seek) {
          val target = (duration / 2).coerceAtLeast(250L)
          instrumentation.runOnMainSync { exo.seekTo(target) }
          waitUntil(timeoutMs = 15_000) {
            var pos = 0L
            instrumentation.runOnMainSync { pos = exo.currentPosition }
            kotlin.math.abs(pos - target) < 700L
          }
        }
      } finally {
        instrumentation.runOnMainSync { exo.release() }
      }
    }

    val video = items.first { it.kind == MediaKind.VIDEO }
    val audio = items.first { it.kind == MediaKind.AUDIO }
    playItem(video, seek = true)
    playItem(audio, seek = false)
  }

  @Test
  fun lockingVault_stopsRangeReadsAndReleasesPlayer() {
    val (opened, items) = createAndImport()
    val video = items.first { it.kind == MediaKind.VIDEO }

    // Lock the FFI session: further authenticated reads must fail closed.
    opened.lock()
    val readError = runCatching {
      opened.readRange(video.fileId, 0u, 16u, null)
    }.exceptionOrNull()
    assertTrue("expected Locked error, got $readError", readError is FfiException.Locked)

    // Re-open through the ViewModel (the real UI path), start the player, then
    // lock from the main thread as MainActivity.onStop does.
    val vm = DurgoViewModel(app)
    viewModel = vm
    waitUntil { vm.screen.value is AppScreen.Unlock }
    vm.onUnlockPasswordChanged(password)
    vm.unlock()
    waitUntil { vm.screen.value is AppScreen.Unlocked }
    waitUntil { vm.gallery.value.items.any { it.kind == MediaKind.VIDEO } }

    val galleryVideo = vm.gallery.value.items.first { it.kind == MediaKind.VIDEO }
    InstrumentationRegistry.getInstrumentation().runOnMainSync {
      vm.openPlayer(galleryVideo)
    }
    waitUntil(timeoutMs = 30_000) { vm.player != null }
    assertNotNull(vm.player)

    // Let ExoPlayer prepare/begin loading through the custom DataSource.
    Thread.sleep(2_000)

    InstrumentationRegistry.getInstrumentation().runOnMainSync {
      vm.lockVault()
    }
    assertNull(vm.player)
    assertTrue(vm.playerState.value is com.yourdomain.durgo.PlayerState.Idle)

    // The on-disk vault still exists and can be unlocked again.
    assertTrue(vaultDir.exists())
  }
}
