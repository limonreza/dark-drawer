package com.yourdomain.durgo.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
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
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.yourdomain.durgo.AppScreen
import com.yourdomain.durgo.DurgoViewModel

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun DurgoApp(viewModel: DurgoViewModel) {
  val screen by viewModel.screen.collectAsStateWithLifecycle()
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
        is AppScreen.Unlocked -> UnlockedScreen(current, viewModel)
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
private fun NoteCard(text: String, warning: Boolean = false, modifier: Modifier = Modifier) {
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
private fun PassphraseField(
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
    modifier = modifier.fillMaxWidth().height(54.dp),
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
    Text(text, style = MaterialTheme.typography.labelLarge)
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
      text = "Your passphrase cannot be reset. If you forget it, your 24-word recovery key is the only way back in.",
      warning = true,
    )
    Spacer(Modifier.height(20.dp))
    PassphraseField(
      value = state.passphrase,
      onValueChange = viewModel::onPassphraseChanged,
      label = "Passphrase",
      enabled = !state.busy,
      modifier = Modifier.testTag("create_passphrase"),
    )
    Spacer(Modifier.height(4.dp))
    Text(
      text = "At least 12 characters. Spaces and symbols are welcome.",
      style = MaterialTheme.typography.bodyMedium,
      color = MistMuted,
    )
    Spacer(Modifier.height(12.dp))
    PassphraseField(
      value = state.confirm,
      onValueChange = viewModel::onConfirmChanged,
      label = "Confirm passphrase",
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
      text = "This recovery key is shown once. It is the only way back in if you forget your passphrase.",
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
    )
    Spacer(Modifier.height(20.dp))
    NoteCard(
      text = "Write the words down in order and keep them offline. Anyone who has them can open your vault.",
      warning = true,
    )
    Spacer(Modifier.height(18.dp))
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
      state.words.chunked(2).forEachIndexed { rowIndex, pair ->
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          pair.forEachIndexed { columnIndex, word ->
            val index = rowIndex * 2 + columnIndex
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
                  modifier = Modifier.width(24.dp),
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
          if (pair.size == 1) Spacer(Modifier.weight(1f))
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
      text = "Enter your passphrase to unlock the vault stored on this device.",
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
    )
    Spacer(Modifier.height(24.dp))
    NoteCard(
      text = "The vault locks automatically when you leave the app. Your passphrase is never stored or sent anywhere.",
    )
    Spacer(Modifier.height(20.dp))
    PassphraseField(
      value = state.passphrase,
      onValueChange = viewModel::onUnlockPassphraseChanged,
      label = "Passphrase",
      enabled = !state.busy,
      imeAction = ImeAction.Done,
      onDone = viewModel::unlock,
      modifier = Modifier.testTag("unlock_passphrase"),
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
        text = "Checking your passphrase and decrypting the vault…",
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
    Spacer(Modifier.height(24.dp))
  }
}

@Composable
private fun UnlockedScreen(state: AppScreen.Unlocked, viewModel: DurgoViewModel) {
  Column(
    modifier = Modifier
      .fillMaxSize()
      .navigationBarsPadding()
      .statusBarsPadding()
      .padding(horizontal = 24.dp, vertical = 20.dp),
    horizontalAlignment = Alignment.CenterHorizontally,
  ) {
    Column(modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth()) {
      Spacer(Modifier.height(12.dp))
      BrandMark()
    }
    Spacer(Modifier.weight(1f))
    Box(
      modifier = Modifier
        .size(78.dp)
        .clip(CircleShape)
        .background(Sage.copy(alpha = 0.12f))
        .border(1.dp, Sage.copy(alpha = 0.35f), CircleShape),
      contentAlignment = Alignment.Center,
    ) {
      Text(
        text = "✓",
        color = Sage,
        fontSize = 34.sp,
        fontWeight = FontWeight.Medium,
      )
    }
    Spacer(Modifier.height(22.dp))
    Text(
      text = "Vault unlocked",
      style = MaterialTheme.typography.headlineMedium,
      color = Mist,
      textAlign = TextAlign.Center,
    )
    Spacer(Modifier.height(10.dp))
    Text(
      text = state.message,
      style = MaterialTheme.typography.bodyLarge,
      color = MistMuted,
      textAlign = TextAlign.Center,
    )
    Spacer(Modifier.height(18.dp))
    NoteCard(
      text = "Gallery, import and secure playback arrive in the next screen group. For now, lock the vault and try unlocking it with your passphrase.",
      modifier = Modifier.widthIn(max = 440.dp),
    )
    Spacer(Modifier.weight(1f))
    OutlinedButton(
      onClick = viewModel::lockVault,
      modifier = Modifier
        .widthIn(max = 520.dp)
        .fillMaxWidth()
        .height(52.dp)
        .testTag("lock_vault"),
      shape = RoundedCornerShape(16.dp),
      border = BorderStroke(1.dp, OutlineSoft),
      colors = ButtonDefaults.outlinedButtonColors(contentColor = Sage),
    ) {
      Text("Lock vault", style = MaterialTheme.typography.labelLarge)
    }
    Spacer(Modifier.height(16.dp))
  }
}
