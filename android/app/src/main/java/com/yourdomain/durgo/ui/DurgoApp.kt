package com.yourdomain.durgo.ui

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items as columnItems
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.yourdomain.durgo.AppPanel
import com.yourdomain.durgo.AppScreen
import com.yourdomain.durgo.ConsentPrompt
import com.yourdomain.durgo.DurgoViewModel
import com.yourdomain.durgo.FolderItem
import com.yourdomain.durgo.GalleryItem
import com.yourdomain.durgo.GalleryTab
import com.yourdomain.durgo.GalleryUiState
import com.yourdomain.durgo.PlayerState
import com.yourdomain.durgo.ViewerState
import uniffi.vault_ffi.MediaKind
import uniffi.vault_ffi.ScrubStatus

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun DurgoApp(viewModel: DurgoViewModel) {
  val screen by viewModel.screen.collectAsStateWithLifecycle()
  val welcomeRestore by viewModel.welcomeRestore.collectAsStateWithLifecycle()
  Surface(color = Ink) {
    Box(
      modifier = Modifier
        .fillMaxSize()
        .background(
          Brush.verticalGradient(listOf(Color(0xFF101816), InkDeep)),
        )
        .semantics { testTagsAsResourceId = true },
    ) {
      when (val current = screen) {
        is AppScreen.Create -> CreateVaultScreen(current, viewModel)
        is AppScreen.Recovery -> RecoveryScreen(current, viewModel)
        is AppScreen.Unlock -> UnlockScreen(current, viewModel)
        is AppScreen.Recover -> RecoverScreen(current, viewModel)
        is AppScreen.Unlocked -> UnlockedScreen(current, viewModel)
      }
      if (welcomeRestore) {
        WelcomeRestoreScreen(viewModel = viewModel, onClose = viewModel::hideWelcomeRestore)
      }
    }
  }
}

@Composable
private fun ScreenFrame(content: @Composable ColumnScope.() -> Unit) {
  Column(
    modifier = Modifier
      .fillMaxSize()
      .imePadding()
      .navigationBarsPadding()
      .statusBarsPadding()
      .verticalScroll(rememberScrollState())
      .padding(horizontal = 24.dp, vertical = 20.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    Column(
      modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth(),
      content = content,
    )
  }
}

@Composable
private fun BrandMark() {
  Row(verticalAlignment = Alignment.CenterVertically) {
    Box(Modifier.size(9.dp).clip(CircleShape).background(Sage))
    Spacer(Modifier.width(10.dp))
    Text(
      text = "DURGO",
      color = Sage,
      style = MaterialTheme.typography.labelMedium.copy(
        letterSpacing = 5.sp,
        fontWeight = FontWeight.Bold,
      ),
    )
  }
}

@Composable
internal fun NoteCard(text: String, warning: Boolean = false, modifier: Modifier = Modifier) {
  Surface(
    modifier = modifier.fillMaxWidth(),
    shape = RoundedCornerShape(18.dp),
    color = if (warning) AmberSurface else SurfaceSoft.copy(alpha = 0.55f),
    border = BorderStroke(
      1.dp,
      if (warning) AmberSoft.copy(alpha = 0.22f) else OutlineSoft.copy(alpha = 0.6f),
    ),
  ) {
    Text(
      text = text,
      modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
      color = if (warning) AmberSoft else MistMuted,
      style = MaterialTheme.typography.bodyMedium,
    )
  }
}

@Composable
private fun PasswordField(
  value: String,
  onValueChange: (String) -> Unit,
  label: String,
  modifier: Modifier = Modifier,
  enabled: Boolean = true,
  imeAction: ImeAction = ImeAction.Next,
  onDone: () -> Unit = {},
) {
  var visible by remember { mutableStateOf(false) }
  OutlinedTextField(
    value = value,
    onValueChange = onValueChange,
    modifier = modifier.fillMaxWidth(),
    enabled = enabled,
    singleLine = true,
    label = { Text(label) },
    visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = imeAction),
    keyboardActions = KeyboardActions(onDone = { onDone() }),
    trailingIcon = {
      TextButton(onClick = { visible = !visible }, enabled = enabled) {
        Text(if (visible) "Hide" else "Show", style = MaterialTheme.typography.labelMedium)
      }
    },
    shape = RoundedCornerShape(14.dp),
    colors = OutlinedTextFieldDefaults.colors(
      focusedBorderColor = Sage,
      focusedLabelColor = Sage,
      cursorColor = Sage,
      unfocusedBorderColor = OutlineSoft,
      disabledBorderColor = OutlineSoft.copy(alpha = 0.5f),
      focusedContainerColor = SurfaceSoft.copy(alpha = 0.45f),
      unfocusedContainerColor = SurfaceSoft.copy(alpha = 0.25f),
      disabledContainerColor = SurfaceSoft.copy(alpha = 0.15f),
      focusedTextColor = Mist,
      unfocusedTextColor = Mist,
      focusedPlaceholderColor = MistMuted,
    ),
  )
}

@Composable
private fun PrimaryButton(
  text: String,
  onClick: () -> Unit,
  modifier: Modifier = Modifier,
  enabled: Boolean = true,
  busy: Boolean = false,
) {
  Button(
    onClick = onClick,
    enabled = enabled && !busy,
    modifier = modifier.fillMaxWidth().heightIn(min = 54.dp),
    contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp),
    shape = RoundedCornerShape(16.dp),
    colors = ButtonDefaults.buttonColors(
      containerColor = Sage,
      contentColor = SageDeep,
      disabledContainerColor = Sage.copy(alpha = 0.32f),
      disabledContentColor = SageDeep.copy(alpha = 0.8f),
    ),
  ) {
    if (busy) {
      CircularProgressIndicator(
        modifier = Modifier.size(18.dp),
        strokeWidth = 2.dp,
        color = SageDeep,
      )
      Spacer(Modifier.width(10.dp))
    }
    Text(text, style = MaterialTheme.typography.labelLarge, textAlign = TextAlign.Center)
  }
}

@Composable
private fun CreateVaultScreen(state: AppScreen.Create, viewModel: DurgoViewModel) {
  val focusManager = LocalFocusManager.current
  ScreenFrame {
    Spacer(Modifier.height(12.dp))
    BrandMark()
    Spacer(Modifier.height(28.dp))
    Text(
      text = "A private vault,\non your device.",
      style = MaterialTheme.typography.headlineLarge,
      color = Mist,
    )
    Spacer(Modifier.height(10.dp))
    Text(
      text = "Photos, videos and audio are encrypted before they are stored. No account, no cloud, no network access.",
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
    )
    Spacer(Modifier.height(24.dp))
    NoteCard(
      text = "If you forget your password, you need your 24 recovery words to set a new one. If you lose both, your files cannot be recovered.",
      warning = true,
    )
    Spacer(Modifier.height(20.dp))
    PasswordField(
      value = state.password,
      onValueChange = viewModel::onPasswordChanged,
      label = "Password",
      enabled = !state.busy,
      modifier = Modifier.testTag("create_password"),
    )
    Spacer(Modifier.height(4.dp))
    Text(
      text = "At least 12 characters. A few random words works well.",
      style = MaterialTheme.typography.bodyMedium,
      color = MistMuted,
    )
    Spacer(Modifier.height(12.dp))
    PasswordField(
      value = state.confirm,
      onValueChange = viewModel::onConfirmChanged,
      label = "Confirm password",
      enabled = !state.busy,
      imeAction = ImeAction.Done,
      onDone = {
        focusManager.clearFocus()
        viewModel.createVault()
      },
      modifier = Modifier.testTag("create_confirm"),
    )
    if (state.error != null) {
      Spacer(Modifier.height(12.dp))
      Text(
        text = state.error,
        modifier = Modifier.testTag("create_error"),
        style = MaterialTheme.typography.bodyMedium,
        color = ErrorSoft,
      )
    }
    Spacer(Modifier.height(22.dp))
    PrimaryButton(
      text = if (state.busy) "Creating your vault…" else "Create vault",
      onClick = {
        focusManager.clearFocus()
        viewModel.createVault()
      },
      enabled = !state.busy,
      busy = state.busy,
      modifier = Modifier.testTag("create_submit"),
    )
    if (state.busy) {
      Spacer(Modifier.height(10.dp))
      Text(
        text = "Key derivation uses Argon2id and can take a few seconds.",
        style = MaterialTheme.typography.bodyMedium,
        color = MistMuted,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
      )
      TextButton(
        onClick = viewModel::cancelCreate,
        modifier = Modifier.testTag("create_cancel"),
      ) {
        Text("Cancel", color = MistMuted)
      }
    } else if (state.vaultExists) {
      Spacer(Modifier.height(8.dp))
      TextButton(
        onClick = viewModel::showUnlock,
        modifier = Modifier.testTag("create_show_unlock"),
      ) {
        Text("Unlock existing vault", color = Sage)
      }
    }
    Spacer(Modifier.height(8.dp))
    TextButton(
      onClick = viewModel::showWelcomeRestore,
      modifier = Modifier.testTag("create_restore_backup"),
    ) {
      Text("Restore from backup", color = MistMuted)
    }
    Spacer(Modifier.height(24.dp))
  }
}

@Composable
private fun RecoveryScreen(state: AppScreen.Recovery, viewModel: DurgoViewModel) {
  BackHandler { if (!state.submitting) viewModel.cancelRecovery() }
  ScreenFrame {
    Spacer(Modifier.height(12.dp))
    BrandMark()
    Spacer(Modifier.height(28.dp))
    Text(
      text = "Save these\n24 words.",
      style = MaterialTheme.typography.headlineLarge,
      color = Mist,
    )
    Spacer(Modifier.height(10.dp))
    Text(
      text = "This recovery key is shown once. It is the only way back in if you forget your password.",
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
    )
    Spacer(Modifier.height(20.dp))
    NoteCard(
      text = "Write the words down in order and keep them offline. Anyone who has them can open your vault.",
      warning = true,
    )
    Spacer(Modifier.height(18.dp))
    val largeText = LocalDensity.current.fontScale >= 1.35f
    val narrowScreen = LocalConfiguration.current.screenWidthDp < 340
    val columns = if (largeText || narrowScreen) 1 else 2
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
      state.words.chunked(columns).forEachIndexed { rowIndex, pair ->
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          pair.forEachIndexed { columnIndex, word ->
            val index = rowIndex * columns + columnIndex
            Surface(
              modifier = Modifier.weight(1f),
              shape = RoundedCornerShape(12.dp),
              color = SurfaceSoft.copy(alpha = 0.72f),
              border = BorderStroke(1.dp, OutlineSoft.copy(alpha = 0.55f)),
            ) {
              Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = (index + 1).toString().padStart(2, '0'),
                  style = MaterialTheme.typography.labelMedium,
                  color = MistMuted,
                  modifier = Modifier.widthIn(min = 24.dp).padding(end = 8.dp),
                )
                Text(
                  text = word,
                  style = MaterialTheme.typography.bodyLarge.copy(
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                  ),
                  color = Mist,
                )
              }
            }
          }
          if (pair.size < columns) {
            repeat(columns - pair.size) { Spacer(Modifier.weight(1f)) }
          }
        }
      }
    }
    Spacer(Modifier.height(18.dp))
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(12.dp))
        .clickable(enabled = !state.submitting) {
          viewModel.setRecoveryChecked(!state.checked)
        }
        .padding(vertical = 4.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Checkbox(
        checked = state.checked,
        onCheckedChange = viewModel::setRecoveryChecked,
        enabled = !state.submitting,
        colors = CheckboxDefaults.colors(
          checkedColor = Sage,
          checkmarkColor = SageDeep,
          uncheckedColor = MistMuted,
        ),
        modifier = Modifier.testTag("recovery_checked"),
      )
      Spacer(Modifier.width(8.dp))
      Text(
        text = "I have written down all 24 words in order.",
        style = MaterialTheme.typography.bodyMedium,
        color = Mist,
      )
    }
    Spacer(Modifier.height(14.dp))
    PrimaryButton(
      text = if (state.submitting) "Finishing…" else "Confirm & finish",
      onClick = viewModel::confirmRecovery,
      enabled = state.checked && !state.submitting,
      busy = state.submitting,
      modifier = Modifier.testTag("recovery_confirm"),
    )
    TextButton(
      onClick = viewModel::cancelRecovery,
      enabled = !state.submitting,
      modifier = Modifier.testTag("recovery_cancel"),
    ) {
      Text("Cancel and discard vault", color = MistMuted)
    }
    Spacer(Modifier.height(20.dp))
  }
}

@Composable
private fun UnlockScreen(state: AppScreen.Unlock, viewModel: DurgoViewModel) {
  if (state.showMemoryPrompt) {
    AlertDialog(
      onDismissRequest = viewModel::dismissMemoryPrompt,
      containerColor = SurfaceRaised,
      titleContentColor = Mist,
      textContentColor = MistMuted,
      shape = RoundedCornerShape(20.dp),
      title = { Text("More memory needed") },
      text = {
        Text("This vault was created with a higher memory setting. Retrying may use more memory and take longer, but your phone can still unlock it.")
      },
      confirmButton = {
        TextButton(
          onClick = viewModel::retryHighMemory,
          modifier = Modifier.testTag("memory_retry"),
        ) {
          Text("Retry anyway", color = Sage)
        }
      },
      dismissButton = {
        TextButton(onClick = viewModel::dismissMemoryPrompt) {
          Text("Cancel", color = MistMuted)
        }
      },
    )
  }
  ScreenFrame {
    Spacer(Modifier.height(12.dp))
    BrandMark()
    Spacer(Modifier.height(28.dp))
    Text(
      text = "Welcome\nback.",
      style = MaterialTheme.typography.headlineLarge,
      color = Mist,
    )
    Spacer(Modifier.height(10.dp))
    Text(
      text = "Enter your password to unlock the vault stored on this device.",
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
    )
    Spacer(Modifier.height(24.dp))
    NoteCard(
      text = "The vault locks automatically when you leave the app. Your password is never stored or sent anywhere.",
    )
    if (state.info != null) {
      Spacer(Modifier.height(12.dp))
      NoteCard(text = state.info)
    }
    Spacer(Modifier.height(20.dp))
    PasswordField(
      value = state.password,
      onValueChange = viewModel::onUnlockPasswordChanged,
      label = "Password",
      enabled = !state.busy,
      imeAction = ImeAction.Done,
      onDone = viewModel::unlock,
      modifier = Modifier.testTag("unlock_password"),
    )
    if (state.error != null) {
      Spacer(Modifier.height(12.dp))
      Text(
        text = state.error,
        modifier = Modifier.testTag("unlock_error"),
        style = MaterialTheme.typography.bodyMedium,
        color = ErrorSoft,
      )
    }
    Spacer(Modifier.height(22.dp))
    PrimaryButton(
      text = if (state.busy) "Unlocking…" else "Unlock",
      onClick = { viewModel.unlock() },
      enabled = !state.busy,
      busy = state.busy,
      modifier = Modifier.testTag("unlock_submit"),
    )
    if (state.busy) {
      Spacer(Modifier.height(10.dp))
      Text(
        text = "Checking your password and decrypting the vault…",
        style = MaterialTheme.typography.bodyMedium,
        color = MistMuted,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
      )
      TextButton(
        onClick = viewModel::cancelUnlock,
        modifier = Modifier.testTag("unlock_cancel"),
      ) {
        Text("Cancel", color = MistMuted)
      }
    }
    if (!state.busy) {
      TextButton(
        onClick = viewModel::showRecoveryReset,
        modifier = Modifier.testTag("unlock_forgot"),
      ) {
        Text("Forgot password?", color = Sage)
      }
      TextButton(
        onClick = viewModel::showWelcomeRestore,
        modifier = Modifier.testTag("unlock_restore_backup"),
      ) {
        Text("Restore from backup", color = MistMuted)
      }
    }
    Spacer(Modifier.height(24.dp))
  }
}

@Composable
private fun RecoverScreen(state: AppScreen.Recover, viewModel: DurgoViewModel) {
  val focusManager = LocalFocusManager.current
  BackHandler { if (!state.busy) viewModel.cancelRecover() }
  ScreenFrame {
    Spacer(Modifier.height(12.dp))
    BrandMark()
    Spacer(Modifier.height(28.dp))
    Text(
      text = "Recover\nyour vault.",
      style = MaterialTheme.typography.headlineLarge,
      color = Mist,
    )
    Spacer(Modifier.height(10.dp))
    Text(
      text = "Enter your 24 recovery words, then choose a new password.",
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
    )
    Spacer(Modifier.height(20.dp))
    NoteCard(
      text = "Older copies of your vault or exported bundles may still open with your old password. Your recovery words stay the same.",
      warning = true,
    )
    Spacer(Modifier.height(18.dp))
    OutlinedTextField(
      value = state.recoveryWords,
      onValueChange = viewModel::onRecoveryWordsChanged,
      modifier = Modifier.fillMaxWidth().testTag("recover_words"),
      enabled = !state.busy,
      minLines = 3,
      maxLines = 6,
      label = { Text("24 recovery words") },
      placeholder = { Text("word one word two …", color = MistMuted) },
      shape = RoundedCornerShape(14.dp),
      colors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = Sage,
        focusedLabelColor = Sage,
        cursorColor = Sage,
        unfocusedBorderColor = OutlineSoft,
        disabledBorderColor = OutlineSoft.copy(alpha = 0.5f),
        focusedContainerColor = SurfaceSoft.copy(alpha = 0.45f),
        unfocusedContainerColor = SurfaceSoft.copy(alpha = 0.25f),
        focusedTextColor = Mist,
        unfocusedTextColor = Mist,
        focusedPlaceholderColor = MistMuted,
      ),
    )
    Spacer(Modifier.height(14.dp))
    PasswordField(
      value = state.password,
      onValueChange = viewModel::onRecoverPasswordChanged,
      label = "New password",
      enabled = !state.busy,
      modifier = Modifier.testTag("recover_password"),
    )
    Spacer(Modifier.height(12.dp))
    PasswordField(
      value = state.confirm,
      onValueChange = viewModel::onRecoverConfirmChanged,
      label = "Confirm new password",
      enabled = !state.busy,
      imeAction = ImeAction.Done,
      onDone = {
        focusManager.clearFocus()
        viewModel.recoverWithWords()
      },
      modifier = Modifier.testTag("recover_confirm"),
    )
    if (state.error != null) {
      Spacer(Modifier.height(12.dp))
      Text(
        text = state.error,
        modifier = Modifier.testTag("recover_error"),
        style = MaterialTheme.typography.bodyMedium,
        color = ErrorSoft,
      )
    }
    Spacer(Modifier.height(22.dp))
    PrimaryButton(
      text = if (state.busy) "Setting new password…" else "Set new password",
      onClick = {
        focusManager.clearFocus()
        viewModel.recoverWithWords()
      },
      enabled = !state.busy,
      busy = state.busy,
      modifier = Modifier.testTag("recover_submit"),
    )
    if (state.busy) {
      Spacer(Modifier.height(10.dp))
      TextButton(
        onClick = viewModel::cancelRecover,
        modifier = Modifier.testTag("recover_cancel"),
      ) {
        Text("Cancel", color = MistMuted)
      }
    }
    Spacer(Modifier.height(18.dp))
    TextButton(
      onClick = viewModel::cancelRecover,
      enabled = !state.busy,
      modifier = Modifier.testTag("recover_back"),
    ) {
      Text("Back to unlock", color = Sage)
    }
    Spacer(Modifier.height(24.dp))
  }
}

@Composable
private fun UnlockedScreen(state: AppScreen.Unlocked, viewModel: DurgoViewModel) {
  val gallery by viewModel.gallery.collectAsStateWithLifecycle()
  val playerState by viewModel.playerState.collectAsStateWithLifecycle()
  val photoPicker = rememberLauncherForActivityResult(
    ActivityResultContracts.PickMultipleVisualMedia(20),
  ) { uris ->
    viewModel.onPickerResult()
    if (uris.isNotEmpty()) viewModel.importUris(uris)
  }
  val filePicker = rememberLauncherForActivityResult(
    ActivityResultContracts.OpenMultipleDocuments(),
  ) { uris ->
    viewModel.onPickerResult()
    if (uris.isNotEmpty()) viewModel.importUris(uris)
  }

  val openItem: (GalleryItem) -> Unit = { item ->
    when (item.kind) {
      MediaKind.VIDEO, MediaKind.AUDIO -> viewModel.openPlayer(item)
      else -> viewModel.openViewer(item)
    }
  }

  val viewer = gallery.viewer
  val panel = gallery.panel
  when {
    playerState !is PlayerState.Idle -> PlayerScreen(playerState, viewModel)
    viewer != null -> ViewerScreen(viewer, gallery.deleting, viewModel)
    panel == AppPanel.BACKUP -> BackupPanelScreen(viewModel, onClose = viewModel::closePanel)
    panel == AppPanel.SECURITY -> SecurityPanelScreen(viewModel)
    else -> GalleryScreen(
      state = state,
      gallery = gallery,
      viewModel = viewModel,
      onOpenItem = openItem,
      onPickPhotos = {
        viewModel.onPickerLaunched()
        photoPicker.launch(
          PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo),
        )
      },
      onPickFiles = {
        viewModel.onPickerLaunched()
        filePicker.launch(arrayOf("*/*"))
      },
    )
  }

  val consent = gallery.pendingConsent
  if (consent != null) {
    ConsentDialog(consent, viewModel)
  }
  val deleteCandidate = gallery.deleteCandidate
  if (deleteCandidate != null) {
    DeleteDialog(deleteCandidate, gallery.deleting, viewModel)
  }
}

@Composable
private fun SecurityPanelScreen(viewModel: DurgoViewModel) {
  // Replaced by change-password / recovery-words controls in the security step.
  PlaceholderPanel(
    title = "Password & recovery",
    body = "Change your password or replace your 24 recovery words. This screen is being added next.",
    onBack = viewModel::closePanel,
  )
}

@Composable
private fun PlaceholderPanel(title: String, body: String, onBack: () -> Unit) {
  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(InkDeep)
      .navigationBarsPadding()
      .statusBarsPadding()
      .padding(20.dp),
  ) {
    TextButton(onClick = onBack, modifier = Modifier.testTag("panel_back")) {
      Text("Back", color = Sage)
    }
    Spacer(Modifier.height(24.dp))
    Text(title, style = MaterialTheme.typography.headlineMedium, color = Mist)
    Spacer(Modifier.height(12.dp))
    Text(body, style = MaterialTheme.typography.bodyLarge, color = MistMuted)
  }
}

@Composable
private fun GalleryScreen(
  state: AppScreen.Unlocked,
  gallery: GalleryUiState,
  viewModel: DurgoViewModel,
  onOpenItem: (GalleryItem) -> Unit,
  onPickPhotos: () -> Unit,
  onPickFiles: () -> Unit,
) {
  var showAddSheet by remember { mutableStateOf(false) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(InkDeep)
      .navigationBarsPadding()
      .statusBarsPadding()
      .padding(horizontal = 16.dp),
  ) {
    GalleryTopBar(
      onLock = viewModel::lockVault,
      onBackup = { viewModel.openPanel(AppPanel.BACKUP) },
      onSecurity = { viewModel.openPanel(AppPanel.SECURITY) },
    )
    Text(
      text = "Your vault",
      style = MaterialTheme.typography.headlineMedium,
      color = Mist,
    )
    Text(
      text = state.message,
      style = MaterialTheme.typography.bodySmall,
      color = MistMuted,
      maxLines = 1,
      overflow = TextOverflow.Ellipsis,
    )
    Spacer(Modifier.height(12.dp))
    GalleryTabs(selected = gallery.tab, onSelect = viewModel::selectTab)
    if (gallery.importing) {
      Spacer(Modifier.height(10.dp))
      ImportProgressCard(gallery, viewModel::cancelImport)
    }
    if (gallery.notice != null) {
      Spacer(Modifier.height(10.dp))
      NoteCard(text = gallery.notice, modifier = Modifier.testTag("gallery_notice"))
    }
    Spacer(Modifier.height(10.dp))
    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
      when (gallery.tab) {
        GalleryTab.PHOTOS -> {
          val visual = gallery.items.filter {
            it.kind == MediaKind.IMAGE || it.kind == MediaKind.VIDEO
          }
          PhotoGrid(items = visual, emptyTitle = "No photos or videos yet",
            emptyBody = "Tap Add to vault to import photos and clips. Metadata is removed by default.",
            onOpenItem = onOpenItem)
        }
        GalleryTab.ALBUMS -> {
          val openFolderId = gallery.openFolderId
          if (openFolderId == null) {
            AlbumsGrid(
              folders = gallery.folders,
              allItems = gallery.items,
              onOpenAlbum = viewModel::openAlbum,
            )
          } else {
            AlbumDetail(
              folderId = openFolderId,
              folders = gallery.folders,
              allItems = gallery.items,
              onBack = viewModel::closeAlbum,
              onOpenItem = onOpenItem,
            )
          }
        }
        GalleryTab.FILES -> {
          val files = gallery.items.filter {
            it.kind == MediaKind.AUDIO || it.kind == MediaKind.OTHER
          }
          FilesList(items = files, onOpenItem = onOpenItem)
        }
      }
    }
    Spacer(Modifier.height(10.dp))
    PrimaryButton(
      text = "Add to vault",
      onClick = { showAddSheet = true },
      modifier = Modifier.testTag("import_button"),
    )
    Spacer(Modifier.height(10.dp))
  }

  if (showAddSheet) {
    AddSourceDialog(
      onDismiss = { showAddSheet = false },
      onPhotos = {
        showAddSheet = false
        onPickPhotos()
      },
      onFiles = {
        showAddSheet = false
        onPickFiles()
      },
    )
  }
}

@Composable
private fun GalleryTopBar(onLock: () -> Unit, onBackup: () -> Unit, onSecurity: () -> Unit) {
  var menuOpen by remember { mutableStateOf(false) }
  Row(
    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    BrandMark()
    Spacer(Modifier.weight(1f))
    TextButton(
      onClick = onLock,
      modifier = Modifier.testTag("lock_vault"),
    ) {
      Text("Lock", color = Sage, style = MaterialTheme.typography.labelLarge)
    }
    Box {
      TextButton(
        onClick = { menuOpen = true },
        modifier = Modifier.testTag("gallery_menu"),
      ) {
        Text("⋯", color = Sage, style = MaterialTheme.typography.headlineSmall)
      }
      DropdownMenu(
        expanded = menuOpen,
        onDismissRequest = { menuOpen = false },
        containerColor = SurfaceRaised,
      ) {
        DropdownMenuItem(
          text = { Text("Backup & restore", color = Mist) },
          onClick = {
            menuOpen = false
            onBackup()
          },
          modifier = Modifier.testTag("menu_backup"),
        )
        DropdownMenuItem(
          text = { Text("Password & recovery", color = Mist) },
          onClick = {
            menuOpen = false
            onSecurity()
          },
          modifier = Modifier.testTag("menu_security"),
        )
      }
    }
  }
}

@Composable
private fun GalleryTabs(selected: GalleryTab, onSelect: (GalleryTab) -> Unit) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .clip(RoundedCornerShape(14.dp))
      .background(SurfaceSoft.copy(alpha = 0.6f))
      .border(1.dp, OutlineSoft.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
      .padding(4.dp),
    horizontalArrangement = Arrangement.spacedBy(4.dp),
  ) {
    GalleryTabSegment("Photos", selected == GalleryTab.PHOTOS,
      { onSelect(GalleryTab.PHOTOS) }, Modifier.weight(1f).testTag("tab_photos"))
    GalleryTabSegment("Albums", selected == GalleryTab.ALBUMS,
      { onSelect(GalleryTab.ALBUMS) }, Modifier.weight(1f).testTag("tab_albums"))
    GalleryTabSegment("Files", selected == GalleryTab.FILES,
      { onSelect(GalleryTab.FILES) }, Modifier.weight(1f).testTag("tab_files"))
  }
}

@Composable
private fun GalleryTabSegment(
  label: String,
  selected: Boolean,
  onClick: () -> Unit,
  modifier: Modifier = Modifier,
) {
  Box(
    modifier = modifier
      .heightIn(min = 40.dp)
      .clip(RoundedCornerShape(10.dp))
      .background(if (selected) Sage else Color.Transparent)
      .clickable(onClick = onClick)
      .padding(vertical = 8.dp),
    contentAlignment = Alignment.Center,
  ) {
    Text(
      text = label,
      style = MaterialTheme.typography.labelLarge,
      color = if (selected) SageDeep else MistMuted,
      textAlign = TextAlign.Center,
    )
  }
}

@Composable
private fun PhotoGrid(
  items: List<GalleryItem>,
  emptyTitle: String,
  emptyBody: String,
  onOpenItem: (GalleryItem) -> Unit,
) {
  if (items.isEmpty()) {
    EmptyGalleryState(title = emptyTitle, body = emptyBody)
    return
  }
  LazyVerticalGrid(
    columns = GridCells.Adaptive(minSize = 104.dp),
    modifier = Modifier.fillMaxSize().testTag("photos_grid"),
    horizontalArrangement = Arrangement.spacedBy(10.dp),
    verticalArrangement = Arrangement.spacedBy(10.dp),
    contentPadding = PaddingValues(bottom = 8.dp),
  ) {
    items(items = items, key = { it.id }) { item ->
      PhotoTile(item = item, onClick = { onOpenItem(item) })
    }
  }
}

@Composable
private fun PhotoTile(item: GalleryItem, onClick: () -> Unit) {
  val shape = RoundedCornerShape(14.dp)
  Column(modifier = Modifier.fillMaxWidth().clickable(onClick = onClick)) {
    Box(
      modifier = Modifier
        .fillMaxWidth()
        .aspectRatio(1f)
        .clip(shape)
        .background(SurfaceRaised)
        .border(1.dp, OutlineSoft.copy(alpha = 0.5f), shape),
    ) {
      val thumbnail = item.thumbnail
      if (thumbnail != null) {
        Image(
          bitmap = thumbnail,
          contentDescription = item.name,
          contentScale = ContentScale.Crop,
          modifier = Modifier.fillMaxSize(),
        )
      } else {
        Text(
          text = kindLabel(item.kind),
          style = MaterialTheme.typography.labelMedium.copy(letterSpacing = 2.sp),
          color = Sage.copy(alpha = 0.85f),
          modifier = Modifier.align(Alignment.Center),
        )
      }
      if (item.kind == MediaKind.VIDEO) {
        Surface(
          color = InkDeep.copy(alpha = 0.55f),
          shape = CircleShape,
          modifier = Modifier.align(Alignment.Center).size(34.dp),
        ) {
          Box(contentAlignment = Alignment.Center) {
            Text("▶", color = Mist, style = MaterialTheme.typography.labelLarge)
          }
        }
      }
      if (item.scrub == ScrubStatus.MODE_B) {
        Surface(
          modifier = Modifier.align(Alignment.TopEnd).padding(6.dp),
          shape = RoundedCornerShape(7.dp),
          color = AmberSurface.copy(alpha = 0.92f),
        ) {
          Text(
            text = "Kept",
            style = MaterialTheme.typography.labelSmall,
            color = AmberSoft,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
          )
        }
      }
    }
    Spacer(Modifier.height(5.dp))
    Text(
      text = item.name,
      maxLines = 1,
      overflow = TextOverflow.Ellipsis,
      style = MaterialTheme.typography.bodySmall,
      color = Mist,
    )
  }
}

@Composable
private fun AlbumsGrid(
  folders: List<FolderItem>,
  allItems: List<GalleryItem>,
  onOpenAlbum: (String) -> Unit,
) {
  if (folders.isEmpty()) {
    EmptyGalleryState(
      title = "No albums yet",
      body = "Existing vault folders appear here as albums. Restore a backup with folders or create folders from the desktop app.",
    )
    return
  }
  LazyVerticalGrid(
    columns = GridCells.Adaptive(minSize = 150.dp),
    modifier = Modifier.fillMaxSize().testTag("albums_grid"),
    horizontalArrangement = Arrangement.spacedBy(12.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
    contentPadding = PaddingValues(bottom = 8.dp),
  ) {
    items(items = folders, key = { it.id }) { folder ->
      val folderItems = allItems.filter { it.folderId == folder.id }
      val cover = folderItems.firstNotNullOfOrNull { it.thumbnail }
      AlbumCard(
        name = folder.name,
        count = folderItems.size,
        cover = cover,
        onClick = { onOpenAlbum(folder.id) },
      )
    }
  }
}

@Composable
private fun AlbumCard(name: String, count: Int, cover: androidx.compose.ui.graphics.ImageBitmap?, onClick: () -> Unit) {
  val shape = RoundedCornerShape(16.dp)
  Column(modifier = Modifier.fillMaxWidth().clickable(onClick = onClick)) {
    Box(
      modifier = Modifier
        .fillMaxWidth()
        .aspectRatio(1.25f)
        .clip(shape)
        .background(SurfaceRaised)
        .border(1.dp, OutlineSoft.copy(alpha = 0.55f), shape),
    ) {
      if (cover != null) {
        Image(
          bitmap = cover,
          contentDescription = name,
          contentScale = ContentScale.Crop,
          modifier = Modifier.fillMaxSize(),
        )
      } else {
        Text(
          text = "ALBUM",
          style = MaterialTheme.typography.labelMedium.copy(letterSpacing = 2.sp),
          color = Sage.copy(alpha = 0.8f),
          modifier = Modifier.align(Alignment.Center),
        )
      }
    }
    Spacer(Modifier.height(7.dp))
    Text(name, maxLines = 1, overflow = TextOverflow.Ellipsis,
      style = MaterialTheme.typography.bodyMedium, color = Mist)
    Text("$count item${if (count == 1) "" else "s"}",
      style = MaterialTheme.typography.labelMedium, color = MistMuted)
  }
}

@Composable
private fun AlbumDetail(
  folderId: String,
  folders: List<FolderItem>,
  allItems: List<GalleryItem>,
  onBack: () -> Unit,
  onOpenItem: (GalleryItem) -> Unit,
) {
  val folder = folders.firstOrNull { it.id == folderId }
  val folderItems = allItems.filter { it.folderId == folderId }
  Column(modifier = Modifier.fillMaxSize()) {
    Row(verticalAlignment = Alignment.CenterVertically) {
      TextButton(onClick = onBack, modifier = Modifier.testTag("album_back")) {
        Text("Albums", color = Sage)
      }
      Text(
        text = folder?.name ?: "Album",
        style = MaterialTheme.typography.titleLarge,
        color = Mist,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )
    }
    Spacer(Modifier.height(8.dp))
    if (folderItems.isEmpty()) {
      EmptyGalleryState(title = "This album is empty", body = "Items moved into this folder will appear here.")
    } else {
      PhotoGrid(
        items = folderItems,
        emptyTitle = "This album is empty",
        emptyBody = "",
        onOpenItem = onOpenItem,
      )
    }
  }
}

@Composable
private fun FilesList(items: List<GalleryItem>, onOpenItem: (GalleryItem) -> Unit) {
  if (items.isEmpty()) {
    EmptyGalleryState(
      title = "No audio or files",
      body = "Audio recordings and other documents you add are listed here.",
    )
    return
  }
  LazyColumn(
    modifier = Modifier.fillMaxSize().testTag("files_list"),
    verticalArrangement = Arrangement.spacedBy(10.dp),
    contentPadding = PaddingValues(bottom = 8.dp),
  ) {
    columnItems(items = items, key = { it.id }) { item ->
      FileRow(item = item, onClick = { onOpenItem(item) })
    }
  }
}

@Composable
private fun FileRow(item: GalleryItem, onClick: () -> Unit) {
  val glyph = if (item.kind == MediaKind.AUDIO) "♪" else "▤"
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .clip(RoundedCornerShape(14.dp))
      .background(SurfaceRaised)
      .border(1.dp, OutlineSoft.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
      .clickable(onClick = onClick)
      .padding(horizontal = 12.dp, vertical = 11.dp)
      .testTag("file_row_${item.id}"),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Box(
      modifier = Modifier.size(42.dp).clip(RoundedCornerShape(12.dp)).background(SurfaceSoft),
      contentAlignment = Alignment.Center,
    ) {
      Text(glyph, color = Sage, style = MaterialTheme.typography.titleMedium)
    }
    Spacer(Modifier.width(12.dp))
    Column(modifier = Modifier.weight(1f)) {
      Text(item.name, color = Mist, style = MaterialTheme.typography.bodyLarge,
        maxLines = 1, overflow = TextOverflow.Ellipsis)
      Text(
        "${formatBytes(item.size)} · ${if (item.scrub == ScrubStatus.MODE_A) "Metadata removed" else "Original kept"}",
        color = MistMuted,
        style = MaterialTheme.typography.labelMedium,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )
    }
    Text(
      text = if (item.kind == MediaKind.AUDIO) "▶" else "›",
      color = Sage,
      style = MaterialTheme.typography.titleLarge,
    )
  }
}

@Composable
private fun EmptyGalleryState(title: String, body: String) {
  Column(
    modifier = Modifier.fillMaxSize().padding(28.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
    verticalArrangement = Arrangement.Center,
  ) {
    Text(title, style = MaterialTheme.typography.titleLarge, color = Mist, textAlign = TextAlign.Center)
    if (body.isNotBlank()) {
      Spacer(Modifier.height(8.dp))
      Text(body, style = MaterialTheme.typography.bodyMedium, color = MistMuted, textAlign = TextAlign.Center)
    }
  }
}

@Composable
private fun AddSourceDialog(
  onDismiss: () -> Unit,
  onPhotos: () -> Unit,
  onFiles: () -> Unit,
) {
  AlertDialog(
    onDismissRequest = onDismiss,
    containerColor = SurfaceRaised,
    titleContentColor = Mist,
    textContentColor = MistMuted,
    shape = RoundedCornerShape(20.dp),
    title = { Text("Add to vault") },
    text = {
      Column {
        AddSourceRow(
          title = "Photos & videos",
          body = "Use the system photo picker",
          glyph = "▣",
          onClick = onPhotos,
        )
        Spacer(Modifier.height(8.dp))
        AddSourceRow(
          title = "Files",
          body = "Audio, documents and other files",
          glyph = "▤",
          onClick = onFiles,
        )
      }
    },
    confirmButton = {
      TextButton(onClick = onDismiss, modifier = Modifier.testTag("add_source_cancel")) {
        Text("Cancel", color = MistMuted)
      }
    },
  )
}

@Composable
private fun AddSourceRow(title: String, body: String, glyph: String, onClick: () -> Unit) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .clip(RoundedCornerShape(14.dp))
      .background(SurfaceSoft.copy(alpha = 0.5f))
      .clickable(onClick = onClick)
      .padding(14.dp)
      .testTag(if (title.startsWith("Photos")) "source_photos" else "source_files"),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Text(glyph, color = Sage, style = MaterialTheme.typography.titleLarge)
    Spacer(Modifier.width(14.dp))
    Column {
      Text(title, color = Mist, style = MaterialTheme.typography.bodyLarge)
      Text(body, color = MistMuted, style = MaterialTheme.typography.bodyMedium)
    }
  }
}

@Composable
private fun ImportProgressCard(gallery: GalleryUiState, onCancel: () -> Unit) {
  Surface(
    modifier = Modifier.fillMaxWidth().testTag("import_progress"),
    shape = RoundedCornerShape(18.dp),
    color = SurfaceRaised,
    border = BorderStroke(1.dp, OutlineSoft.copy(alpha = 0.6f)),
  ) {
    Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(
          text = "Importing ${gallery.importIndex} of ${gallery.importTotal}",
          style = MaterialTheme.typography.titleMedium,
          color = Mist,
          modifier = Modifier.weight(1f),
        )
        TextButton(
          onClick = onCancel,
          modifier = Modifier.testTag("import_cancel"),
        ) {
          Text("Cancel", color = MistMuted)
        }
      }
      val total = gallery.importTotalBytes
      if (total != null && total > 0u) {
        val fraction = (gallery.importCompleted.toDouble() / total.toDouble()).toFloat().coerceIn(0f, 1f)
        LinearProgressIndicator(
          progress = { fraction },
          modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
          color = Sage,
          trackColor = SurfaceSoft,
        )
        Spacer(Modifier.height(6.dp))
        Text(
          text = "${formatBytes(gallery.importCompleted)} of ${formatBytes(total)}",
          style = MaterialTheme.typography.labelMedium,
          color = MistMuted,
        )
      } else {
        LinearProgressIndicator(
          modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
          color = Sage,
          trackColor = SurfaceSoft,
        )
      }
    }
  }
}

@Composable
private fun ViewerScreen(viewer: ViewerState, deleting: Boolean, viewModel: DurgoViewModel) {
  BackHandler { viewModel.closeViewer() }
  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(InkDeep)
      .navigationBarsPadding()
      .statusBarsPadding(),
  ) {
    Row(
      modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      TextButton(
        onClick = viewModel::closeViewer,
        modifier = Modifier.testTag("viewer_back"),
      ) {
        Text("Back", color = Sage)
      }
      Spacer(Modifier.weight(1f))
      TextButton(
        onClick = { viewModel.requestDelete(viewer.item) },
        enabled = !deleting,
        modifier = Modifier.testTag("viewer_delete"),
      ) {
        Text("Delete", color = ErrorSoft)
      }
    }
    Text(
      text = viewer.item.name,
      style = MaterialTheme.typography.titleMedium,
      color = Mist,
      maxLines = 2,
      overflow = TextOverflow.Ellipsis,
      modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp),
    )
    Spacer(Modifier.height(8.dp))
    Box(
      modifier = Modifier.weight(1f).fillMaxWidth().padding(12.dp),
      contentAlignment = Alignment.Center,
    ) {
      when {
        viewer.loading -> CircularProgressIndicator(color = Sage)
        viewer.image != null -> Image(
          bitmap = viewer.image,
          contentDescription = viewer.item.name,
          contentScale = ContentScale.Fit,
          modifier = Modifier.fillMaxSize().testTag("viewer_image"),
        )
        viewer.error != null -> Text(
          text = viewer.error,
          style = MaterialTheme.typography.bodyLarge,
          color = ErrorSoft,
          textAlign = TextAlign.Center,
        )
        else -> Column(horizontalAlignment = Alignment.CenterHorizontally) {
          Text(
            text = kindLabel(viewer.item.kind),
            style = MaterialTheme.typography.headlineMedium,
            color = Sage,
          )
          Spacer(Modifier.height(8.dp))
          Text(
            text = "No preview is available for this file type. It is stored encrypted in your vault.",
            style = MaterialTheme.typography.bodyMedium,
            color = MistMuted,
            textAlign = TextAlign.Center,
          )
        }
      }
    }
    Row(
      modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Text(
        text = formatBytes(viewer.item.size),
        style = MaterialTheme.typography.labelMedium,
        color = MistMuted,
      )
      Text(
        text = if (viewer.item.scrub == ScrubStatus.MODE_A) "Metadata removed" else "Original kept",
        style = MaterialTheme.typography.labelMedium,
        color = if (viewer.item.scrub == ScrubStatus.MODE_B) AmberSoft else MistMuted,
      )
    }
  }
}

@Composable
private fun ConsentDialog(prompt: ConsentPrompt, viewModel: DurgoViewModel) {
  AlertDialog(
    onDismissRequest = { viewModel.respondConsent(false) },
    containerColor = SurfaceRaised,
    titleContentColor = Mist,
    textContentColor = MistMuted,
    shape = RoundedCornerShape(20.dp),
    title = { Text("Store original without scrubbing?") },
    text = {
      Column {
        if (prompt.fileName.isNotBlank()) {
          Text(
            text = prompt.fileName,
            style = MaterialTheme.typography.labelMedium,
            color = MistMuted,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
          )
          Spacer(Modifier.height(10.dp))
        }
        Text(prompt.body, style = MaterialTheme.typography.bodyMedium)
      }
    },
    confirmButton = {
      TextButton(
        onClick = { viewModel.respondConsent(true) },
        modifier = Modifier.testTag("consent_store"),
      ) {
        Text("Store original", color = Sage)
      }
    },
    dismissButton = {
      TextButton(
        onClick = { viewModel.respondConsent(false) },
        modifier = Modifier.testTag("consent_cancel"),
      ) {
        Text("Cancel", color = MistMuted)
      }
    },
  )
}

@Composable
private fun DeleteDialog(item: GalleryItem, deleting: Boolean, viewModel: DurgoViewModel) {
  AlertDialog(
    onDismissRequest = viewModel::cancelDelete,
    containerColor = SurfaceRaised,
    titleContentColor = Mist,
    textContentColor = MistMuted,
    shape = RoundedCornerShape(20.dp),
    title = { Text("Delete from vault?") },
    text = {
      Column {
        Text(
          text = item.name,
          style = MaterialTheme.typography.labelMedium,
          color = MistMuted,
          maxLines = 2,
          overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(10.dp))
        Text(
          text = "This removes the encrypted copy from Durgo. The original file on your device is not changed.",
          style = MaterialTheme.typography.bodyMedium,
        )
      }
    },
    confirmButton = {
      TextButton(
        onClick = viewModel::confirmDelete,
        enabled = !deleting,
        modifier = Modifier.testTag("delete_confirm"),
      ) {
        Text(if (deleting) "Deleting…" else "Delete", color = ErrorSoft)
      }
    },
    dismissButton = {
      TextButton(
        onClick = viewModel::cancelDelete,
        enabled = !deleting,
        modifier = Modifier.testTag("delete_cancel"),
      ) {
        Text("Cancel", color = MistMuted)
      }
    },
  )
}

@Composable
private fun PlayerScreen(playerState: PlayerState, viewModel: DurgoViewModel) {
  val player = viewModel.player

  val playing: Boolean
  val item: GalleryItem?
  val error: String?
  when (playerState) {
    is PlayerState.Playing -> {
      playing = true
      item = playerState.item
      error = null
    }
    is PlayerState.Paused -> {
      playing = false
      item = playerState.item
      error = null
    }
    is PlayerState.Error -> {
      playing = false
      item = null
      error = playerState.message
    }
    PlayerState.Idle -> {
      playing = false
      item = null
      error = null
    }
  }

  // Poll the ExoPlayer position/duration on the main thread without writing
  // decrypted media anywhere.
  val position by produceState(initialValue = 0L to 0L, player) {
    while (true) {
      val p = player
      value = if (p != null) {
        val duration = if (p.duration > 0L) p.duration else 0L
        p.currentPosition.coerceIn(0L, duration.coerceAtLeast(0L)) to duration
      } else {
        0L to 0L
      }
      kotlinx.coroutines.delay(250L)
    }
  }
  val positionMs = position.first
  val durationMs = position.second

  BackHandler { viewModel.closePlayer() }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .background(InkDeep)
      .navigationBarsPadding()
      .statusBarsPadding(),
  ) {
    Row(
      modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      TextButton(
        onClick = { viewModel.closePlayer() },
        modifier = Modifier.testTag("player_back"),
      ) {
        Text("Back", color = Sage)
      }
      Spacer(Modifier.weight(1f))
    }

    if (error != null) {
      Box(
        modifier = Modifier.weight(1f).fillMaxWidth().padding(12.dp),
        contentAlignment = Alignment.Center,
      ) {
        Text(
          text = error,
          style = MaterialTheme.typography.bodyLarge,
          color = ErrorSoft,
          textAlign = TextAlign.Center,
        )
      }
    } else if (item != null && player != null) {
      val isVideo = item.kind == MediaKind.VIDEO
      Box(
        modifier = Modifier
          .weight(1f)
          .fillMaxWidth()
          .padding(if (isVideo) 0.dp else 24.dp),
        contentAlignment = Alignment.Center,
      ) {
        if (isVideo) {
          AndroidView(
            factory = { ctx ->
              androidx.media3.ui.PlayerView(ctx).apply {
                this.player = player
                useController = true
                layoutParams = android.view.ViewGroup.LayoutParams(
                  android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                  android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                )
              }
            },
            modifier = Modifier.fillMaxSize().testTag("player_video_view"),
          )
        } else {
          Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
              text = kindLabel(item.kind),
              style = MaterialTheme.typography.headlineLarge,
              color = Sage,
            )
            Spacer(Modifier.height(16.dp))
            Text(
              text = "Playing audio from your encrypted vault.",
              style = MaterialTheme.typography.bodyMedium,
              color = MistMuted,
              textAlign = TextAlign.Center,
            )
          }
        }
      }
      Spacer(Modifier.height(12.dp))
      Text(
        text = item.name,
        style = MaterialTheme.typography.titleMedium,
        color = Mist,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp),
      )
      Spacer(Modifier.height(8.dp))
      Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp),
        verticalAlignment = Alignment.CenterVertically,
      ) {
        IconButton(
          onClick = { viewModel.playPause() },
          modifier = Modifier.testTag("player_play_pause"),
        ) {
          val icon = if (playing) "⏸" else "▶"
          Text(text = icon, style = MaterialTheme.typography.titleLarge)
        }
        Spacer(Modifier.width(8.dp))
        Text(
          text = "${formatPosition(positionMs)} / ${formatPosition(durationMs)}",
          style = MaterialTheme.typography.labelMedium,
          color = MistMuted,
        )
      }
      Spacer(Modifier.height(8.dp))
      Slider(
        value = if (durationMs > 0) (positionMs.toFloat() / durationMs.toFloat()).coerceIn(0f, 1f) else 0f,
        onValueChange = { fraction ->
          if (durationMs > 0) viewModel.seekTo((fraction * durationMs).toLong())
        },
        valueRange = 0f..1f,
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp).testTag("player_seek"),
      )
      Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Text(
          text = formatBytes(item.size),
          style = MaterialTheme.typography.labelMedium,
          color = MistMuted,
        )
        Text(
          text = if (item.scrub == ScrubStatus.MODE_A) "Metadata removed" else "Original kept",
          style = MaterialTheme.typography.labelMedium,
          color = if (item.scrub == ScrubStatus.MODE_B) AmberSoft else MistMuted,
        )
      }
    }
  }
}

private fun formatPosition(ms: Long): String {
  val totalSeconds = (ms / 1000).coerceAtLeast(0)
  val minutes = totalSeconds / 60
  val seconds = totalSeconds % 60
  return "%02d:%02d".format(minutes, seconds)
}

private fun kindLabel(kind: MediaKind): String = when (kind) {
  MediaKind.IMAGE -> "PHOTO"
  MediaKind.VIDEO -> "VIDEO"
  MediaKind.AUDIO -> "AUDIO"
  MediaKind.OTHER -> "FILE"
}

private fun formatBytes(bytes: ULong): String {
  val value = bytes.toDouble()
  return when {
    bytes < 1024u -> "$bytes B"
    value < 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.1f KB", value / 1024.0)
    value < 1024.0 * 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.1f MB", value / (1024.0 * 1024.0))
    else -> String.format(java.util.Locale.US, "%.1f GB", value / (1024.0 * 1024.0 * 1024.0))
  }
}
