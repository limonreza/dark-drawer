package com.yourdomain.durgo

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import java.io.File
import java.io.IOException

/**
 * The backup feature reuses the path-based FFI bundle API. The system file /
 * folder pickers return content URIs, so encrypted bundle bytes are staged in
 * app-private storage only for the duration of the operation and removed in
 * `finally`. Bundles are already encrypted with the vault credential; this is
 * not decrypted media staging. See ADR 0030 addendum and THREAT_MODEL.md.
 */
sealed interface BackupSource {
  /** Single `.drg` archive document. */
  data class Archive(val uri: Uri) : BackupSource

  /** Explicitly selected split-part documents (no sibling scanning). */
  data class Parts(val uris: List<Uri>) : BackupSource

  /** A picked folder tree containing header/manifest/blobs. */
  data class FolderTree(val treeUri: Uri) : BackupSource
}

object BackupStorage {
  const val MIME_DIR = "vnd.android.document/directory"

  fun stagingRoot(context: Context): File =
    File(context.filesDir, "backup-staging").apply { mkdirs() }

  /** Copies one picked archive document to a staging file and returns it. */
  fun stageArchive(context: Context, uri: Uri, stageDir: File): File {
    val dest = File(stageDir, "source-archive.drg")
    context.contentResolver.openInputStream(uri)?.use { input ->
      dest.outputStream().use { output -> input.copyTo(output, 256 * 1024) }
    } ?: throw IOException("cannot open selected backup file")
    return dest
  }

  /** Reads explicitly selected split parts into memory for the FFI. */
  fun readParts(context: Context, uris: List<Uri>): List<ByteArray> {
    return uris.map { uri ->
      context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
        ?: throw IOException("cannot open a selected backup part")
    }
  }

  /**
   * Copies a picked folder tree into a local staging directory with the bundle
   * layout (`header.drg`, `manifest.drg`, `blobs/...`).
   */
  fun stageFolderTree(context: Context, treeUri: Uri, stageDir: File): File {
    val root = File(stageDir, "folder-bundle").apply { mkdirs() }
    val resolver = context.contentResolver
    val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
    copyTreeRecursively(context, treeUri, rootDocId, root)
    return root
  }

  private fun copyTreeRecursively(
    context: Context,
    treeUri: Uri,
    docId: String,
    destDir: File,
  ) {
    val resolver = context.contentResolver
    val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
    resolver.query(
      childrenUri,
      arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
      ),
      null, null, null,
    )?.use { cursor ->
      val idIndex = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
      val nameIndex = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
      val mimeIndex = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
      while (cursor.moveToNext()) {
        val childId = cursor.getString(idIndex) ?: continue
        val name = sanitizeEntryName(cursor.getString(nameIndex)) ?: continue
        val mime = cursor.getString(mimeIndex)
        if (mime == MIME_DIR) {
          val childDir = File(destDir, name).apply { mkdirs() }
          copyTreeRecursively(context, treeUri, childId, childDir)
        } else {
          val target = File(destDir, name)
          val childUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
          resolver.openInputStream(childUri)?.use { input ->
            target.outputStream().use { output -> input.copyTo(output, 256 * 1024) }
          } ?: throw IOException("cannot read backup folder entry")
        }
      }
    }
  }

  /** Copies a locally produced bundle file to a user-chosen document URI. */
  fun copyFileToDocument(context: Context, source: File, destUri: Uri) {
    context.contentResolver.openOutputStream(destUri, "w")?.use { output ->
      source.inputStream().use { input -> input.copyTo(output, 256 * 1024) }
    } ?: throw IOException("cannot write to selected destination")
  }

  /** Copies all files produced by the FFI into a picked destination tree. */
  fun copyDirToTree(context: Context, sourceDir: File, treeUri: Uri) {
    val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
    val rootUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)
    sourceDir.walkTopDown().filter { it.isFile }.forEach { file ->
      val relative = file.relativeTo(sourceDir).invariantSeparatorsPath
      val createdUri = createTreeFile(context, rootUri, treeUri, relative)
      context.contentResolver.openOutputStream(createdUri, "w")?.use { output ->
        file.inputStream().use { input -> input.copyTo(output, 256 * 1024) }
      } ?: throw IOException("cannot write backup file to destination folder")
    }
  }

  /** Creates parent directories as needed and returns the file document URI. */
  private fun createTreeFile(
    context: Context,
    rootUri: Uri,
    treeUri: Uri,
    relativePath: String,
  ): Uri {
    val resolver = context.contentResolver
    val parts = relativePath.split('/').filter { it.isNotEmpty() }
    var parentUri = rootUri
    var parentDocId = DocumentsContract.getDocumentId(rootUri)
    parts.dropLast(1).forEach { dirName ->
      val existing = findTreeChild(context, treeUri, parentDocId, dirName, directory = true)
      parentUri = existing ?: DocumentsContract.createDocument(
        resolver, parentUri, MIME_DIR, dirName,
      ) ?: throw IOException("cannot create backup folder")
      parentDocId = DocumentsContract.getDocumentId(parentUri)
    }
    val fileName = parts.last()
    val existingFile = findTreeChild(context, treeUri, parentDocId, fileName, directory = false)
    if (existingFile != null) {
      DocumentsContract.deleteDocument(resolver, existingFile)
    }
    return DocumentsContract.createDocument(
      resolver, parentUri, "application/octet-stream", fileName,
    ) ?: throw IOException("cannot create backup file")
  }

  private fun findTreeChild(
    context: Context,
    treeUri: Uri,
    parentDocId: String,
    displayName: String,
    directory: Boolean,
  ): Uri? {
    val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
    context.contentResolver.query(
      childrenUri,
      arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
      ),
      null, null, null,
    )?.use { cursor ->
      val idIndex = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
      val nameIndex = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
      val mimeIndex = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
      while (cursor.moveToNext()) {
        val name = cursor.getString(nameIndex)
        val mime = cursor.getString(mimeIndex)
        val isDir = mime == MIME_DIR
        if (name == displayName && isDir == directory) {
          val childId = cursor.getString(idIndex) ?: continue
          return DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
        }
      }
    }
    return null
  }

  /** Avoids path traversal names from a hostile backup tree listing. */
  private fun sanitizeEntryName(raw: String?): String? {
    val name = raw?.trim().orEmpty()
    if (name.isEmpty() || name == "." || name == ".." || name.contains('/') || name.contains('\\')) {
      return null
    }
    return name
  }

  fun deleteQuietly(file: File?) {
    if (file == null) return
    try {
      file.deleteRecursively()
    } catch (_: Throwable) {
      // Best-effort cleanup; stale staging is also swept on next start.
    }
  }

  /** Removes staging directories left by cancelled/crashed earlier runs. */
  fun cleanStaleStaging(context: Context) {
    try {
      stagingRoot(context).listFiles()?.forEach { it.deleteRecursively() }
    } catch (_: Throwable) {
      // Best-effort startup sweep.
    }
  }
}
