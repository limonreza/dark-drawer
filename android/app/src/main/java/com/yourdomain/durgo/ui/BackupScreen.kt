package com.yourdomain.durgo.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.yourdomain.durgo.BackupFormatChoice
import com.yourdomain.durgo.BackupSource
import com.yourdomain.durgo.DurgoViewModel

@Composable
fun BackupPanelScreen(viewModel: DurgoViewModel, onClose: () -> Unit) {
  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(InkDeep)
      .navigationBarsPadding()
      .statusBarsPadding(),
  ) {
    BackupTopBar(title = "Backup & restore", onClose = onClose, closeTag = "backup_close")
    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp),
    ) {
      ExportSection(viewModel)
      Spacer(Modifier.height(18.dp))
      VerifyAndRestoreSection(viewModel, allowWipeReplace = true)
      Spacer(Modifier.height(28.dp))
    }
  }
}

@Composable
fun WelcomeRestoreScreen(viewModel: DurgoViewModel, onClose: () -> Unit) {
  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(InkDeep)
      .navigationBarsPadding()
      .statusBarsPadding(),
  ) {
    BackupTopBar(title = "Restore a backup", onClose = onClose, closeTag = "welcome_restore_close")
    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp),
    ) {
      NoteCard(
        text = "Restore an encrypted Durgo backup onto this phone. The backup password or 24 recovery words are required.",
      )
      Spacer(Modifier.height(16.dp))
      VerifyAndRestoreSection(viewModel, allowWipeReplace = false)
      Spacer(Modifier.height(28.dp))
    }
  }
}

@Composable
private fun BackupTopBar(title: String, onClose: () -> Unit, closeTag: String) {
  Row(
    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    TextButton(onClick = onClose, modifier = Modifier.testTag(closeTag)) {
      Text("Back", color = Sage)
    }
    Spacer(Modifier.weight(1f))
    Text(
      text = title,
      style = MaterialTheme.typography.titleMedium,
      color = Mist,
      maxLines = 1,
      overflow = TextOverflow.Ellipsis,
    )
    Spacer(Modifier.weight(1f))
  }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ExportSection(viewModel: DurgoViewModel) {
  var partSize by remember { mutableStateOf(64L * 1024L * 1024L) }
  val archiveCreator = rememberLauncherForActivityResult(
    ActivityResultContracts.CreateDocument("application/octet-stream"),
  ) { uri ->
    viewModel.onPickerResult()
    if (uri != null) viewModel.exportBackup(BackupFormatChoice.ARCHIVE, uri, null)
  }
  val folderTree = rememberLauncherForActivityResult(
    ActivityResultContracts.OpenDocumentTree(),
  ) { uri ->
    viewModel.onPickerResult()
    if (uri != null) viewModel.exportBackup(BackupFormatChoice.FOLDER, uri, null)
  }
  val partsTree = rememberLauncherForActivityResult(
    ActivityResultContracts.OpenDocumentTree(),
  ) { uri ->
    viewModel.onPickerResult()
    if (uri != null) viewModel.exportBackup(BackupFormatChoice.PARTS, uri, partSize)
  }

  SectionCard(title = "1. Export backup") {
    Text(
      text = "The backup is fully encrypted. Save it somewhere separate from this phone.",
      style = MaterialTheme.typography.bodyMedium,
      color = MistMuted,
    )
    Spacer(Modifier.height(12.dp))
    OutlinedButton(
      onClick = {
        viewModel.onPickerLaunched()
        archiveCreator.launch("durgo-backup.drg")
      },
      modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("backup_export_archive"),
      shape = RoundedCornerShape(14.dp),
    ) { Text("Single backup file (.drg)", color = Sage) }
    Spacer(Modifier.height(8.dp))
    OutlinedButton(
      onClick = {
        viewModel.onPickerLaunched()
        folderTree.launch(null)
      },
      modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("backup_export_folder"),
      shape = RoundedCornerShape(14.dp),
    ) { Text("Folder backup", color = Sage) }
    Spacer(Modifier.height(12.dp))
    Text("Split parts", style = MaterialTheme.typography.labelLarge, color = Mist)
    Spacer(Modifier.height(6.dp))
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
      listOf(16L to "16 MB", 64L to "64 MB", 256L to "256 MB").forEach { (mb, label) ->
        val bytes = mb * 1024L * 1024L
        ChoiceChip(
          label = label,
          selected = partSize == bytes,
          onClick = { partSize = bytes },
          tag = "backup_part_$mb",
        )
      }
    }
    Spacer(Modifier.height(8.dp))
    OutlinedButton(
      onClick = {
        viewModel.onPickerLaunched()
        partsTree.launch(null)
      },
      modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("backup_export_parts"),
      shape = RoundedCornerShape(14.dp),
    ) { Text("Split-part backup to a folder", color = Sage) }
  }
}

@Composable
private fun VerifyAndRestoreSection(viewModel: DurgoViewModel, allowWipeReplace: Boolean) {
  var source by remember { mutableStateOf<BackupSource?>(null) }
  var secret by remember { mutableStateOf("") }
  var useRecovery by remember { mutableStateOf(false) }
  var showWipeConfirm by remember { mutableStateOf(false) }

  val archivePicker = rememberLauncherForActivityResult(
    ActivityResultContracts.OpenDocument(),
  ) { uri ->
    viewModel.onPickerResult()
    if (uri != null) source = BackupSource.Archive(uri)
  }
  val partsPicker = rememberLauncherForActivityResult(
    ActivityResultContracts.OpenMultipleDocuments(),
  ) { uris ->
    viewModel.onPickerResult()
    if (uris.isNotEmpty()) source = BackupSource.Parts(uris)
  }
  val folderPicker = rememberLauncherForActivityResult(
    ActivityResultContracts.OpenDocumentTree(),
  ) { uri ->
    viewModel.onPickerResult()
    if (uri != null) source = BackupSource.FolderTree(uri)
  }

  SectionCard(title = "2. Verify or restore") {
    Text(
      text = "Choose what kind of backup you have.",
      style = MaterialTheme.typography.bodyMedium,
      color = MistMuted,
    )
    Spacer(Modifier.height(10.dp))
    OutlinedButton(
      onClick = {
        viewModel.onPickerLaunched()
        archivePicker.launch(arrayOf("*/*"))
      },
      modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp).testTag("backup_choose_archive"),
      shape = RoundedCornerShape(13.dp),
    ) { Text("Choose backup file", color = Sage) }
    Spacer(Modifier.height(8.dp))
    OutlinedButton(
      onClick = {
        viewModel.onPickerLaunched()
        partsPicker.launch(arrayOf("*/*"))
      },
      modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp).testTag("backup_choose_parts"),
      shape = RoundedCornerShape(13.dp),
    ) { Text("Choose split-part files", color = Sage) }
    Spacer(Modifier.height(8.dp))
    OutlinedButton(
      onClick = {
        viewModel.onPickerLaunched()
        folderPicker.launch(null)
      },
      modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp).testTag("backup_choose_folder"),
      shape = RoundedCornerShape(13.dp),
    ) { Text("Choose backup folder", color = Sage) }

    Spacer(Modifier.height(10.dp))
    SourceSummary(source)

    Spacer(Modifier.height(12.dp))
    CredentialFields(
      secret = secret,
      onSecret = { secret = it },
      useRecovery = useRecovery,
      onToggleMode = { useRecovery = !useRecovery },
    )

    Spacer(Modifier.height(12.dp))
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
      OutlinedButton(
        onClick = { source?.let(viewModel::quickVerify) },
        enabled = source != null,
        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("backup_quick_verify"),
        shape = RoundedCornerShape(14.dp),
      ) { Text("Quick check", color = Sage) }
      Button(
        onClick = {
          source?.let {
            viewModel.fullVerify(it, secret, useRecovery)
          }
        },
        enabled = source != null && secret.isNotBlank(),
        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("backup_full_verify"),
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Sage, contentColor = SageDeep),
      ) { Text("Full verify") }
    }

    if (allowWipeReplace) {
      Spacer(Modifier.height(12.dp))
      Button(
        onClick = { showWipeConfirm = true },
        enabled = source != null && secret.isNotBlank(),
        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("backup_restore_wipe"),
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(containerColor = ErrorSoft, contentColor = InkDeep),
      ) { Text("Restore and replace this vault") }
    } else {
      Spacer(Modifier.height(12.dp))
      Button(
        onClick = {
          source?.let { viewModel.restoreFresh(it, secret, useRecovery) }
        },
        enabled = source != null && secret.isNotBlank(),
        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("backup_restore_fresh"),
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Sage, contentColor = SageDeep),
      ) { Text("Restore backup") }
    }

    Spacer(Modifier.height(10.dp))
    Text(
      text = "Restoring does not change older backups. They still open with the password or recovery words that were current when they were made, even after you change them here.",
      style = MaterialTheme.typography.bodySmall,
      color = MistMuted,
    )
  }

  BackupStatusCard(viewModel)

  if (showWipeConfirm) {
    AlertDialog(
      onDismissRequest = { showWipeConfirm = false },
      containerColor = SurfaceRaised,
      titleContentColor = Mist,
      textContentColor = MistMuted,
      shape = RoundedCornerShape(20.dp),
      title = { Text("Replace the vault on this phone?") },
      text = {
        Text(
          "This permanently removes the current vault and its items from this phone, then restores the selected backup. " +
            "Your backup file is not modified. Older backups keep their old password and recovery words.",
        )
      },
      confirmButton = {
        TextButton(
          onClick = {
            showWipeConfirm = false
            source?.let { viewModel.restoreWipeAndReplace(it, secret, useRecovery) }
          },
          modifier = Modifier.testTag("backup_confirm_wipe"),
        ) { Text("Replace & restore", color = ErrorSoft) }
      },
      dismissButton = {
        TextButton(onClick = { showWipeConfirm = false }) {
          Text("Cancel", color = MistMuted)
        }
      },
    )
  }
}

@Composable
private fun SourceSummary(source: BackupSource?) {
  val text = when (source) {
    null -> "No backup selected."
    is BackupSource.Archive -> "One backup file selected."
    is BackupSource.Parts -> "${source.uris.size} split-part file${if (source.uris.size == 1) "" else "s"} selected."
    is BackupSource.FolderTree -> "Backup folder selected."
  }
  Surface(
    shape = RoundedCornerShape(12.dp),
    color = SurfaceSoft.copy(alpha = 0.5f),
    modifier = Modifier.fillMaxWidth().testTag("backup_source_summary"),
  ) {
    Text(text, modifier = Modifier.padding(12.dp), color = MistMuted,
      style = MaterialTheme.typography.bodyMedium)
  }
}

@Composable
private fun CredentialFields(
  secret: String,
  onSecret: (String) -> Unit,
  useRecovery: Boolean,
  onToggleMode: () -> Unit,
) {
  var visible by remember { mutableStateOf(false) }
  TextButton(onClick = onToggleMode, modifier = Modifier.testTag("backup_recovery_toggle")) {
    Text(
      if (useRecovery) "Using 24 recovery words — tap to use password"
      else "Using password — tap to use 24 recovery words",
      color = Sage,
      style = MaterialTheme.typography.labelMedium,
    )
  }
  Spacer(Modifier.height(4.dp))
  OutlinedTextField(
    value = secret,
    onValueChange = onSecret,
    modifier = Modifier.fillMaxWidth().testTag("backup_secret"),
    singleLine = !useRecovery,
    minLines = if (useRecovery) 3 else 1,
    label = { Text(if (useRecovery) "24 recovery words" else "Backup password") },
    visualTransformation = if (!useRecovery && !visible) PasswordVisualTransformation() else VisualTransformation.None,
    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
    trailingIcon = if (useRecovery) null else {
      { TextButton(onClick = { visible = !visible }) { Text(if (visible) "Hide" else "Show") } }
    },
    shape = RoundedCornerShape(14.dp),
    colors = OutlinedTextFieldDefaults.colors(
      focusedBorderColor = Sage,
      focusedLabelColor = Sage,
      cursorColor = Sage,
      unfocusedBorderColor = OutlineSoft,
      focusedContainerColor = SurfaceSoft.copy(alpha = 0.45f),
      unfocusedContainerColor = SurfaceSoft.copy(alpha = 0.25f),
      focusedTextColor = Mist,
      unfocusedTextColor = Mist,
    ),
  )
}

@Composable
private fun ChoiceChip(label: String, selected: Boolean, onClick: () -> Unit, tag: String) {
  Box(
    modifier = Modifier
      .clip(RoundedCornerShape(999.dp))
      .background(if (selected) Sage else SurfaceSoft.copy(alpha = 0.6f))
      .border(1.dp, if (selected) Sage else OutlineSoft, RoundedCornerShape(999.dp))
      .clickable(onClick = onClick)
      .padding(horizontal = 14.dp, vertical = 8.dp)
      .testTag(tag),
  ) {
    Text(label, color = if (selected) SageDeep else MistMuted,
      style = MaterialTheme.typography.labelLarge)
  }
}

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
  Surface(
    shape = RoundedCornerShape(18.dp),
    color = SurfaceRaised,
    border = BorderStroke(1.dp, OutlineSoft.copy(alpha = 0.55f)),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Column(modifier = Modifier.padding(16.dp)) {
      Text(title, style = MaterialTheme.typography.titleMedium, color = Mist)
      Spacer(Modifier.height(10.dp))
      content()
    }
  }
}

@Composable
private fun BackupStatusCard(viewModel: DurgoViewModel) {
  val backup by viewModel.backup.collectAsStateWithLifecycle()
  val b = backup
  if (!b.busy && b.error == null && b.result == null &&
    b.quickResult == null && b.fullResult == null
  ) {
    return
  }
  Spacer(Modifier.height(14.dp))
  Surface(
    shape = RoundedCornerShape(16.dp),
    color = SurfaceRaised,
    border = BorderStroke(1.dp, OutlineSoft.copy(alpha = 0.55f)),
    modifier = Modifier.fillMaxWidth().testTag("backup_status"),
  ) {
    Column(modifier = Modifier.padding(14.dp)) {
      val error = b.error
      val full = b.fullResult
      val quick = b.quickResult
      val result = b.result
      when {
        b.busy -> {
          Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Sage)
            Spacer(Modifier.size(10.dp))
            Text(b.headline.ifBlank { "Working…" }, color = Mist,
              style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
            TextButton(onClick = viewModel::cancelBackup, modifier = Modifier.testTag("backup_cancel")) {
              Text("Cancel", color = MistMuted)
            }
          }
          val total = b.total
          if (!b.indeterminate && total != null && total > 0uL) {
            val fraction = (b.completed.toDouble() / total.toDouble())
              .toFloat().coerceIn(0f, 1f)
            Spacer(Modifier.height(8.dp))
            LinearProgressIndicator(
              progress = { fraction },
              modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
              color = Sage,
              trackColor = SurfaceSoft,
            )
            Spacer(Modifier.height(6.dp))
            Text(
              "${formatBackupBytes(b.completed)} / ${formatBackupBytes(total)}",
              color = MistMuted,
              style = MaterialTheme.typography.labelMedium,
            )
          } else {
            Spacer(Modifier.height(8.dp))
            LinearProgressIndicator(
              modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
              color = Sage,
              trackColor = SurfaceSoft,
            )
          }
        }
        error != null -> Text(error, color = ErrorSoft,
          style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("backup_error"))
        full != null -> Text(full, color = Mist,
          style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("backup_full_result"))
        quick != null -> Text(quick, color = Mist,
          style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("backup_quick_result"))
        result != null -> Text(result, color = Sage,
          style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("backup_result"))
      }
    }
  }
}

private fun formatBackupBytes(bytes: ULong?): String {
  if (bytes == null) return "…"
  val value = bytes.toDouble()
  return when {
    bytes < 1024u -> "$bytes B"
    value < 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.1f KB", value / 1024.0)
    value < 1024.0 * 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.1f MB", value / (1024.0 * 1024.0))
    else -> String.format(java.util.Locale.US, "%.2f GB", value / (1024.0 * 1024.0 * 1024.0))
  }
}
