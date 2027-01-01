package com.yourdomain.durgo

import android.graphics.Color
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import com.yourdomain.durgo.ui.DurgoApp
import com.yourdomain.durgo.ui.DurgoTheme

class MainActivity : ComponentActivity() {
  private val viewModel: DurgoViewModel by viewModels()

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    if (!BuildConfig.DEBUG) {
      window.setFlags(
        WindowManager.LayoutParams.FLAG_SECURE,
        WindowManager.LayoutParams.FLAG_SECURE,
      )
    }
    enableEdgeToEdge(
      statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
      navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
    )
    setContent {
      DurgoTheme {
        DurgoApp(viewModel)
      }
    }
  }

  override fun onStop() {
    super.onStop()
    if (!isChangingConfigurations && !viewModel.isPickerPending()) {
      viewModel.onBackground()
    }
  }

  override fun onResume() {
    super.onResume()
    viewModel.onForeground()
  }
}
