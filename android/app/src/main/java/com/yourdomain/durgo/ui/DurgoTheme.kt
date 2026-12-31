package com.yourdomain.durgo.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val Ink = Color(0xFF0B100F)
val InkDeep = Color(0xFF070B0A)
val SurfaceRaised = Color(0xFF141C1A)
val SurfaceSoft = Color(0xFF1B2623)
val Mist = Color(0xFFE6EFEC)
val MistMuted = Color(0xFFA7B8B3)
val Sage = Color(0xFF8EDCCB)
val SageDeep = Color(0xFF0B2B24)
val OutlineSoft = Color(0xFF32433F)
val AmberSoft = Color(0xFFF0D6A4)
val AmberSurface = Color(0xFF2A2114)
val ErrorSoft = Color(0xFFFFB4AB)

private val DurgoColors = darkColorScheme(
  primary = Sage,
  onPrimary = SageDeep,
  primaryContainer = Color(0xFF143B33),
  onPrimaryContainer = Color(0xFFC9F4EA),
  secondary = Color(0xFFB8CBC5),
  onSecondary = Color(0xFF1A2A26),
  background = Ink,
  onBackground = Mist,
  surface = SurfaceRaised,
  onSurface = Mist,
  surfaceVariant = SurfaceSoft,
  onSurfaceVariant = MistMuted,
  outline = OutlineSoft,
  outlineVariant = Color(0xFF26332F),
  error = ErrorSoft,
  onError = Color(0xFF690005),
  errorContainer = Color(0xFF4A1714),
  onErrorContainer = Color(0xFFFFDAD6),
)

private val DurgoType = Typography(
  headlineLarge = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.SemiBold,
    fontSize = 32.sp,
    lineHeight = 38.sp,
    letterSpacing = (-0.6).sp,
  ),
  headlineMedium = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.SemiBold,
    fontSize = 26.sp,
    lineHeight = 32.sp,
    letterSpacing = (-0.4).sp,
  ),
  titleLarge = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.SemiBold,
    fontSize = 20.sp,
    lineHeight = 26.sp,
  ),
  titleMedium = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.Medium,
    fontSize = 16.sp,
    lineHeight = 22.sp,
  ),
  bodyLarge = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.Normal,
    fontSize = 16.sp,
    lineHeight = 24.sp,
  ),
  bodyMedium = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.Normal,
    fontSize = 14.sp,
    lineHeight = 21.sp,
  ),
  labelLarge = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.SemiBold,
    fontSize = 15.sp,
    lineHeight = 20.sp,
    letterSpacing = 0.1.sp,
  ),
  labelMedium = TextStyle(
    fontFamily = FontFamily.SansSerif,
    fontWeight = FontWeight.Medium,
    fontSize = 12.sp,
    lineHeight = 16.sp,
    letterSpacing = 0.4.sp,
  ),
)

@Composable
fun DurgoTheme(content: @Composable () -> Unit) {
  MaterialTheme(
    colorScheme = DurgoColors,
    typography = DurgoType,
    content = content,
  )
}
