package com.yourdomain.durgo

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaDataSource
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import androidx.media3.datasource.TransferListener
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import kotlin.math.max
import kotlin.math.roundToInt
import uniffi.vault_ffi.CancelToken
import uniffi.vault_ffi.Vault

private const val DEFAULT_CHUNK_BYTES = 4L * 1024L * 1024L

/**
 * A seekable source for the Rust importer, backed by an open file descriptor
 * path. Provider descriptors that the app cannot reopen (and non-seekable
 * pipes) are staged as an original input file in a private cache file that is
 * unlinked as soon as it is open; decrypted vault media is never written to
 * disk.
 */
class SeekableImportSource internal constructor(
  val sourcePath: String,
  private val closeables: List<Closeable>,
) : Closeable {
  override fun close() {
    closeables.asReversed().forEach { closeable ->
      try {
        closeable.close()
      } catch (_: Throwable) {
        // Ignore cleanup failures.
      }
    }
  }
}

fun prepareImportSource(
  context: Context,
  uri: Uri,
  isCancelled: () -> Boolean = { false },
): SeekableImportSource? {
  val pfd = try {
    context.contentResolver.openFileDescriptor(uri, "r")
  } catch (_: Throwable) {
    null
  } ?: return null
  val seekable = try {
    Os.lseek(pfd.fileDescriptor, 0L, OsConstants.SEEK_CUR)
    true
  } catch (_: ErrnoException) {
    false
  }
  if (seekable) {
    val directPath = "/proc/self/fd/${pfd.fd}"
    val direct = try {
      val reopened = Os.open(directPath, OsConstants.O_RDONLY, 0)
      Os.close(reopened)
      true
    } catch (_: ErrnoException) {
      false
    }
    if (direct) {
      return SeekableImportSource(directPath, listOf(pfd))
    }
  }
  val copied = copyToSeekableSource(context, pfd, seekable, isCancelled)
  try {
    pfd.close()
  } catch (_: Throwable) {
    // Ignore cleanup failures.
  }
  return copied
}

private fun copyToSeekableSource(
  context: Context,
  pfd: ParcelFileDescriptor,
  seekable: Boolean,
  isCancelled: () -> Boolean,
): SeekableImportSource? {
  if (seekable) {
    try {
      Os.lseek(pfd.fileDescriptor, 0L, OsConstants.SEEK_SET)
    } catch (_: ErrnoException) {
      return null
    }
  }
  var tempFile: File? = null
  var tempPfd: ParcelFileDescriptor? = null
  try {
    tempFile = File.createTempFile("durgo-import-", ".tmp", context.cacheDir)
    val input = FileInputStream(pfd.fileDescriptor)
    FileOutputStream(tempFile).use { out ->
      val buffer = ByteArray(64 * 1024)
      while (true) {
        if (isCancelled()) {
          buffer.fill(0)
          tempFile?.delete()
          return null
        }
        val read = input.read(buffer)
        if (read < 0) break
        out.write(buffer, 0, read)
      }
      buffer.fill(0)
      out.flush()
    }
    tempPfd = ParcelFileDescriptor.open(tempFile, ParcelFileDescriptor.MODE_READ_ONLY)
    val deleted = tempFile.delete()
    if (!deleted) {
      tempPfd.close()
      return null
    }
    // The original file is now an unlinked, app-private inode. Verify the
    // importer can reopen its descriptor before handing over the path.
    val reopened = Os.open("/proc/self/fd/${tempPfd.fd}", OsConstants.O_RDONLY, 0)
    Os.close(reopened)
  } catch (_: Throwable) {
    try {
      tempPfd?.close()
    } catch (_: Throwable) {
      // Ignore cleanup failures.
    }
    tempFile?.delete()
    return null
  }
  val kept = tempPfd ?: return null
  return SeekableImportSource("/proc/self/fd/${kept.fd}", listOf(kept))
}

fun cleanStaleImportFiles(context: Context) {
  try {
    context.cacheDir.listFiles()?.forEach { file ->
      if (file.isFile && file.name.startsWith("durgo-import-")) {
        file.delete()
      }
    }
  } catch (_: Throwable) {
    // Best-effort cleanup only.
  }
}

fun bytesToHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

fun hexToBytes(hex: String): ByteArray {
  require(hex.length % 2 == 0) { "invalid hex length" }
  return ByteArray(hex.length / 2) { index ->
    hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
  }
}

/**
 * Sequential plaintext input stream backed by authenticated FFI range reads.
 * No plaintext is ever written to disk; the buffer is zeroized on close.
 */
class VaultRangeInputStream(
  private val vault: Vault,
  private val fileId: ByteArray,
  private val size: Long,
  private val chunkBytes: Long = DEFAULT_CHUNK_BYTES,
  private val cancel: CancelToken?,
) : InputStream() {
  private var nextRead = 0L
  private var window: ByteArray = ByteArray(0)
  private var windowPos = 0
  private var closed = false

  private fun fill(): Boolean {
    if (closed) throw IOException("stream closed")
    if (nextRead >= size) return false
    val remaining = size - nextRead
    val want = minOf(max(1L, chunkBytes), remaining)
    val loaded = vault.readRange(fileId, nextRead.toULong(), want.toULong(), cancel)
    nextRead += loaded.size.toLong()
    window.fill(0)
    window = loaded
    windowPos = 0
    return window.isNotEmpty()
  }

  override fun read(): Int {
    val one = ByteArray(1)
    val count = read(one, 0, 1)
    return if (count <= 0) -1 else one[0].toInt() and 0xff
  }

  override fun read(b: ByteArray, off: Int, len: Int): Int {
    if (len == 0) return 0
    if (off < 0 || len < 0 || off + len > b.size) throw IndexOutOfBoundsException()
    var copied = 0
    while (copied < len) {
      if (windowPos >= window.size) {
        if (!fill()) break
      }
      val available = window.size - windowPos
      val take = minOf(available, len - copied)
      System.arraycopy(window, windowPos, b, off + copied, take)
      windowPos += take
      copied += take
    }
    return if (copied == 0) -1 else copied
  }

  override fun close() {
    if (!closed) {
      closed = true
      window.fill(0)
      window = ByteArray(0)
    }
  }
}

/**
 * Seekable MediaDataSource over encrypted FFI range reads for in-memory
 * video thumbnailing. Caches one chunk window and zeroizes it on close.
 */
class VaultMediaDataSource(
  private val vault: Vault,
  private val fileId: ByteArray,
  private val size: Long,
  private val chunkBytes: Long = DEFAULT_CHUNK_BYTES,
  private val cancel: CancelToken?,
) : MediaDataSource() {
  private var cacheStart = 0L
  private var cache: ByteArray = ByteArray(0)

  private fun loadWindow(position: Long) {
    val aligned = (position / chunkBytes) * chunkBytes
    if (cache.isNotEmpty() && position >= cacheStart && position < cacheStart + cache.size) return
    val want = minOf(chunkBytes, size - aligned)
    if (want <= 0) return
    val loaded = vault.readRange(fileId, aligned.toULong(), want.toULong(), cancel)
    cache.fill(0)
    cache = loaded
    cacheStart = aligned
  }

  override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
    if (size == 0) return 0
    if (position < 0 || position >= this.size) return -1
    try {
      loadWindow(position)
    } catch (error: Throwable) {
      throw IOException("read failed", error)
    }
    if (cache.isEmpty() || position < cacheStart) return -1
    val inCache = (position - cacheStart).toInt()
    if (inCache >= cache.size) return -1
    val available = cache.size - inCache
    val take = minOf(available, size, buffer.size - offset)
    if (take <= 0) return -1
    System.arraycopy(cache, inCache, buffer, offset, take)
    return take
  }

  override fun getSize(): Long = size

  override fun close() {
    cache.fill(0)
    cache = ByteArray(0)
  }
}

fun decodeStoredThumbnail(data: ByteArray?): Bitmap? {
  if (data == null || data.isEmpty()) return null
  return try {
    BitmapFactory.decodeByteArray(data, 0, data.size)
  } catch (_: Throwable) {
    null
  }
}

private fun sampleSize(width: Int, height: Int, maxDimension: Int): Int {
  var sample = 1
  val longest = max(width, height)
  while (longest / sample > maxDimension) sample *= 2
  return sample
}

fun decodeImageFromVault(
  vault: Vault,
  fileId: ByteArray,
  size: Long,
  maxDimension: Int,
  chunkBytes: Long,
  cancel: CancelToken?,
): Bitmap? {
  if (size <= 0) return null
  val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
  VaultRangeInputStream(vault, fileId, size, chunkBytes, cancel).use { stream ->
    BitmapFactory.decodeStream(stream, null, bounds)
  }
  if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
  val options = BitmapFactory.Options().apply {
    inSampleSize = sampleSize(bounds.outWidth, bounds.outHeight, maxDimension)
  }
  val decoded = VaultRangeInputStream(vault, fileId, size, chunkBytes, cancel).use { stream ->
    BitmapFactory.decodeStream(stream, null, options)
  } ?: return null
  return decoded
}

private fun scaleBitmap(source: Bitmap, maxDimension: Int): Bitmap {
  val longest = max(source.width, source.height)
  if (longest <= maxDimension) return source
  val scale = maxDimension.toFloat() / longest.toFloat()
  val width = max(1, (source.width * scale).roundToInt())
  val height = max(1, (source.height * scale).roundToInt())
  val scaled = Bitmap.createScaledBitmap(source, width, height, true)
  if (scaled !== source) source.recycle()
  return scaled
}

fun encodeThumbnail(source: Bitmap): ByteArray? {
  var bitmap = scaleBitmap(source, 512)
  try {
    var quality = 82
    while (quality >= 40) {
      val out = ByteArrayOutputStream()
      if (!bitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)) return null
      val bytes = out.toByteArray()
      if (bytes.isNotEmpty() && bytes.size <= 1024 * 1024) return bytes
      quality -= 14
    }
    return null
  } finally {
    if (!bitmap.isRecycled) bitmap.recycle()
  }
}

fun createImageThumbnail(
  vault: Vault,
  fileId: ByteArray,
  size: Long,
  chunkBytes: Long,
  cancel: CancelToken?,
): ByteArray? {
  val bitmap = decodeImageFromVault(vault, fileId, size, 512, chunkBytes, cancel) ?: return null
  return encodeThumbnail(bitmap)
}

fun createVideoThumbnail(
  vault: Vault,
  fileId: ByteArray,
  size: Long,
  chunkBytes: Long,
  cancel: CancelToken?,
): ByteArray? {
  if (size <= 0) return null
  val source = VaultMediaDataSource(vault, fileId, size, chunkBytes, cancel)
  val retriever = MediaMetadataRetriever()
  try {
    retriever.setDataSource(source)
    val frame = if (Build.VERSION.SDK_INT >= 27) {
      retriever.getScaledFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 512, 512)
        ?: retriever.frameAtTime
    } else {
      retriever.getFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
        ?: retriever.frameAtTime
    }
    return frame?.let { encodeThumbnail(it) }
  } catch (_: Throwable) {
    return null
  } finally {
    try {
      retriever.release()
    } catch (_: Throwable) {
      // Ignore cleanup failures.
    }
    source.close()
  }
}

/**
 * Media3 [`DataSource`] backed by authenticated FFI [`Vault.readRange`] calls.
 * Decrypted media stays in memory; nothing is written to disk.
 */
class VaultDataSource(
  private val vault: Vault,
  private val fileId: ByteArray,
  private val size: Long,
  private val chunkBytes: Long = DEFAULT_CHUNK_BYTES,
  private val cancel: CancelToken?,
) : DataSource {
  private var position = 0L
  private var opened = false
  private var cacheStart = 0L
  private var cache: ByteArray = ByteArray(0)

  override fun addTransferListener(transferListener: TransferListener) {
    // No transfer listeners needed; playback state is observed by the UI.
  }

  override fun getUri(): Uri {
    return Uri.EMPTY
  }

  override fun open(dataSpec: DataSpec): Long {
    position = dataSpec.position.coerceAtLeast(0)
    cacheStart = position
    cache = ByteArray(0)
    opened = true
    val remaining = size - position
    return if (remaining > 0) remaining else -1L
  }

  override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
    if (!opened) throw IllegalStateException("Call open() before read()")
    if (cancel?.isCancelled() == true) throw IOException("operation cancelled")
    if (position >= size || length == 0) return -1

    var copied = 0
    while (copied < length) {
      if (position >= size) break
      if (position < cacheStart || position >= cacheStart + cache.size) {
        // Load a new cache window at an aligned chunk boundary.
        val aligned = (position / chunkBytes) * chunkBytes
        val want = minOf(chunkBytes, size - aligned)
        if (want <= 0) break
        val loaded = vault.readRange(fileId, aligned.toULong(), want.toULong(), cancel)
        cache.fill(0)
        cache = loaded
        cacheStart = aligned
        if (cache.isEmpty()) break
      }
      val inCache = (position - cacheStart).toInt()
      val available = cache.size - inCache
      if (available <= 0) break
      val take = minOf(available, length - copied)
      System.arraycopy(cache, inCache, buffer, offset + copied, take)
      position += take
      copied += take
    }
    return if (copied == 0) -1 else copied
  }

  override fun close() {
    opened = false
    cache.fill(0)
    cache = ByteArray(0)
    position = 0
  }
}

/**
 * [`DataSource.Factory`] that creates [`VaultDataSource`] instances backed by
 * [`Vault.readRange`]. One factory per media item; the file ID and size are
 * fixed at factory creation time so the `DataSource` never needs to parse a
 * URI to locate the vault item.
 */
class VaultDataSourceFactory(
  private val vault: Vault,
  private val fileId: ByteArray,
  private val size: Long,
  private val chunkBytes: Long = DEFAULT_CHUNK_BYTES,
) : DataSource.Factory {
  override fun createDataSource(): DataSource {
    return VaultDataSource(vault, fileId, size, chunkBytes, null)
  }
}
