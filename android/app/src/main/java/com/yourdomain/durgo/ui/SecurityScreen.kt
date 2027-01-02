package com.yourdomain.durgo.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.yourdomain.durgo.DurgoViewModel

@Composable
fun SecurityPanelScreen(viewModel: DurgoViewModel, onClose: () -> Unit) {
  val security by viewModel.security.collectAsStateWithLifecycle()
  val words = security.recoveryWords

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
      TextButton(onClick = onClose, modifier = Modifier.testTag("security_close")) {
        Text("Back", color = Sage)
      }
      Spacer(Modifier.weight(1f))
      Text("Password & recovery", style = MaterialTheme.typography.titleMedium, color = Mist)
      Spacer(Modifier.weight(1f))
    }

    if (words != null) {
      RecoveryRotationWords(
        words = words,
        busy = security.busy,
        onConfirm = viewModel::confirmRecoveryRotation,
        onCancel = viewModel::cancelRecoveryRotation,
      )
      return@Column
    }

    Column(
      modifier = Modifier
        .weight(1f)
        .verticalScroll(rememberScrollState())
        .padding(horizontal = 20.dp),
    ) {
      PasswordChangeCard(
        busy = security.busy,
        passwordChanged = security.passwordChanged,
        error = if (security.passwordChanged) null else security.error,
        onSubmit = viewModel::changePassword,
      )
      Spacer(Modifier.height(16.dp))
      RecoveryRotationCard(
        busy = security.busy,
        recoveryDone = security.recoveryDone,
        error = if (security.recoveryDone) null else security.error,
        onStart = viewModel::startRecoveryRotation,
      )
      Spacer(Modifier.height(24.dp))
    }
  }
}

@Composable
private fun PasswordChangeCard(
  busy: Boolean,
  passwordChanged: Boolean,
  error: String?,
  onSubmit: (String, String, String) -> Unit,
) {
  var current by remember { mutableStateOf("") }
  var newPassword by remember { mutableStateOf("") }
  var confirm by remember { mutableStateOf("") }

  SecurityCard(title = "Change password") {
    WarningNote(
      "Changing your password updates only this device's current vault header. " +
        "Older backups, exported bundles and old copies still open with the old password.",
    )
    Spacer(Modifier.height(12.dp))
    SecretField(current, { current = it }, "Current password", "sec_current_password")
    Spacer(Modifier.height(10.dp))
    SecretField(newPassword, { newPassword = it }, "New password", "sec_new_password")
    Spacer(Modifier.height(4.dp))
    Text(
      "At least 12 characters. A few random words works well.",
      style = MaterialTheme.typography.bodySmall,
      color = MistMuted,
    )
    Spacer(Modifier.height(10.dp))
    SecretField(confirm, { confirm = it }, "Confirm new password", "sec_confirm_password", ImeAction.Done)
    if (error != null) {
      Spacer(Modifier.height(10.dp))
      Text(error, color = ErrorSoft, style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.testTag("sec_password_error"))
    }
    if (passwordChanged) {
      Spacer(Modifier.height(10.dp))
      Text("Password changed. Your recovery words are unchanged.", color = Sage,
        style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("sec_password_done"))
    }
    Spacer(Modifier.height(14.dp))
    Button(
      onClick = { onSubmit(current, newPassword, confirm) },
      enabled = !busy,
      modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("sec_change_submit"),
      shape = RoundedCornerShape(14.dp),
      colors = ButtonDefaults.buttonColors(containerColor = Sage, contentColor = SageDeep),
    ) {
      if (busy) CircularProgressIndicator(Modifier.height(18.dp), strokeWidth = 2.dp, color = SageDeep)
      else Text("Change password")
    }
  }
}

@Composable
private fun RecoveryRotationCard(
  busy: Boolean,
  recoveryDone: Boolean,
  error: String?,
  onStart: (String) -> Unit,
) {
  var current by remember { mutableStateOf("") }
  SecurityCard(title = "Replace recovery words") {
    WarningNote(
      "Your new 24 words replace the old recovery key for this vault from now on. " +
        "Old backups and older bundles still open with the OLD recovery words, so keep the old words until " +
        "you have fresh backups. Write the new words down offline.",
    )
    Spacer(Modifier.height(12.dp))
    SecretField(current, { current = it }, "Current password to authorize", "sec_recovery_password")
    if (error != null) {
      Spacer(Modifier.height(10.dp))
      Text(error, color = ErrorSoft, style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.testTag("sec_recovery_error"))
    }
    if (recoveryDone) {
      Spacer(Modifier.height(10.dp))
      Text("Recovery words replaced. Store the new words safely.", color = Sage,
        style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("sec_recovery_done"))
    }
    Spacer(Modifier.height(14.dp))
    OutlinedButton(
      onClick = { onStart(current) },
      enabled = !busy,
      modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("sec_rotate_submit"),
      shape = RoundedCornerShape(14.dp),
    ) {
      if (busy) {
        CircularProgressIndicator(Modifier.height(18.dp), strokeWidth = 2.dp, color = Sage)
      } else {
        Text("Replace recovery words", color = Sage)
      }
    }
  }
}

@Composable
private fun RecoveryRotationWords(
  words: List<String>,
  busy: Boolean,
  onConfirm: () -> Unit,
  onCancel: () -> Unit,
) {
  var checked by remember { mutableStateOf(false) }
  Column(
    modifier = Modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState())
      .padding(horizontal = 20.dp),
  ) {
    Text("Save your new 24 words", style = MaterialTheme.typography.headlineSmall, color = Mist)
    Spacer(Modifier.height(8.dp))
    WarningNote("Old backups still accept your old recovery words. These new words protect this vault going forward.")
    Spacer(Modifier.height(14.dp))
    val columns = 2
    words.chunked(columns).forEachIndexed { rowIndex, rowWords ->
      Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        rowWords.forEachIndexed { columnIndex, word ->
          val index = rowIndex * columns + columnIndex
          Row(
            modifier = Modifier
              .weight(1f)
              .padding(vertical = 3.dp)
              .background(SurfaceSoft.copy(alpha = 0.7f), RoundedCornerShape(10.dp))
              .padding(horizontal = 10.dp, vertical = 9.dp),
          ) {
            Text("${index + 1}".padStart(2, '0'), color = MistMuted,
              style = MaterialTheme.typography.labelMedium)
            Spacer(Modifier.width(8.dp))
            Text(word, color = Mist, fontFamily = FontFamily.Monospace,
              fontWeight = FontWeight.Medium, style = MaterialTheme.typography.bodyMedium,
              modifier = Modifier.testTag("sec_word_$index"))
          }
        }
        if (rowWords.size < columns) repeat(columns - rowWords.size) { Spacer(Modifier.weight(1f)) }
      }
    }
    Spacer(Modifier.height(14.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
      Checkbox(
        checked = checked,
        onCheckedChange = { checked = it },
        colors = CheckboxDefaults.colors(checkedColor = Sage, checkmarkColor = SageDeep,
          uncheckedColor = MistMuted),
        modifier = Modifier.testTag("sec_recovery_check"),
      )
      Text("I have written down all 24 new words in order.", color = Mist,
        style = MaterialTheme.typography.bodyMedium)
    }
    Spacer(Modifier.height(10.dp))
    Button(
      onClick = onConfirm,
      enabled = checked && !busy,
      modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("sec_recovery_confirm"),
      shape = RoundedCornerShape(14.dp),
      colors = ButtonDefaults.buttonColors(containerColor = Sage, contentColor = SageDeep),
    ) { Text("Confirm new recovery words") }
    TextButton(onClick = onCancel, modifier = Modifier.testTag("sec_recovery_cancel")) {
      Text("Cancel", color = MistMuted)
    }
    Spacer(Modifier.height(20.dp))
  }
}

@Composable
private fun SecurityCard(title: String, content: @Composable () -> Unit) {
  Column(
    modifier = Modifier
      .fillMaxWidth()
      .background(SurfaceRaised, RoundedCornerShape(18.dp))
      .padding(16.dp),
  ) {
    Text(title, style = MaterialTheme.typography.titleMedium, color = Mist)
    Spacer(Modifier.height(10.dp))
    content()
  }
}

@Composable
private fun WarningNote(text: String) {
  Column(
    modifier = Modifier
      .fillMaxWidth()
      .background(AmberSurface, RoundedCornerShape(14.dp))
      .padding(horizontal = 14.dp, vertical = 12.dp),
  ) {
    Text(text, color = AmberSoft, style = MaterialTheme.typography.bodyMedium)
  }
}

@Composable
private fun SecretField(
  value: String,
  onChange: (String) -> Unit,
  label: String,
  tag: String,
  imeAction: ImeAction = ImeAction.Next,
) {
  var visible by remember { mutableStateOf(false) }
  OutlinedTextField(
    value = value,
    onValueChange = onChange,
    modifier = Modifier.fillMaxWidth().testTag(tag),
    singleLine = true,
    label = { Text(label) },
    visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = imeAction),
    trailingIcon = {
      TextButton(onClick = { visible = !visible }) {
        Text(if (visible) "Hide" else "Show", color = Sage)
      }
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
