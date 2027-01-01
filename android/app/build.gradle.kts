import java.util.Properties

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.compose.compiler)
}

val repoRoot = rootProject.projectDir.resolve("..").canonicalFile
val branding = Properties().apply {
  rootProject.projectDir.resolve("../branding.toml").inputStream().use { load(it) }
}
fun Properties.tomlString(key: String): String? =
  getProperty(key)?.trim()?.removeSurrounding("\"")?.takeIf { it.isNotEmpty() }

val brandingDisplayName: String = branding.tomlString("display_name")
  ?: error("branding.toml is missing display_name")
val brandingPackageId: String = branding.tomlString("package_id")
  ?: error("branding.toml is missing package_id")

val localProperties = Properties().apply {
  val file = rootProject.projectDir.resolve("local.properties")
  if (file.isFile) file.inputStream().use { load(it) }
}
val ndkHome: String = sequenceOf(
  System.getenv("ANDROID_NDK_HOME"),
  System.getenv("ANDROID_NDK_ROOT"),
  localProperties.getProperty("ndk.dir"),
  sequenceOf(
    localProperties.getProperty("sdk.dir"),
    System.getenv("ANDROID_HOME"),
    System.getenv("ANDROID_SDK_ROOT"),
  ).filterNotNull().mapNotNull { sdk ->
    file(sdk).resolve("ndk").listFiles()?.maxByOrNull { it.name }?.absolutePath
  }.firstOrNull(),
  "/opt/homebrew/share/android-ndk",
).firstOrNull { !it.isNullOrBlank() && file(it).isDirectory }
  ?: error("Android NDK not found. Set ANDROID_NDK_HOME or ndk.dir in android/local.properties")

val cargoBin: String = sequenceOf(
  System.getenv("CARGO"),
  file(System.getProperty("user.home")).resolve(".cargo/bin/cargo").absolutePath,
  "/opt/homebrew/bin/cargo",
).firstOrNull { !it.isNullOrBlank() && file(it).isFile }
  ?: error("cargo not found. Install Rust or set CARGO.")

val cargoPath = "${file(cargoBin).parent}:${System.getenv("PATH") ?: ""}"

val hostFfiLib = repoRoot.resolve(
  "target/debug/" + if (System.getProperty("os.name").lowercase().contains("mac")) {
    "libvault_ffi.dylib"
  } else {
    "libvault_ffi.so"
  }
)

val cargoBuildHost = tasks.register<Exec>("cargoBuildHost") {
  description = "Builds the host vault-ffi library used to generate UniFFI bindings."
  workingDir(repoRoot)
  environment("PATH", cargoPath)
  commandLine(cargoBin, "build", "-p", "vault-ffi")
  inputs.files(fileTree(repoRoot.resolve("crates")) { include("**/*.rs", "**/Cargo.toml") })
  inputs.file(repoRoot.resolve("Cargo.toml"))
  inputs.file(repoRoot.resolve("Cargo.lock"))
  outputs.file(hostFfiLib)
}

val generateUniffiBindings = tasks.register<Exec>("generateUniffiBindings") {
  description = "Generates UniFFI Kotlin bindings from the built vault-ffi library."
  dependsOn(cargoBuildHost)
  val outDir = layout.buildDirectory.dir("generated/uniffi").get().asFile
  doFirst {
    outDir.deleteRecursively()
    outDir.mkdirs()
  }
  workingDir(repoRoot)
  environment("PATH", cargoPath)
  commandLine(
    cargoBin, "run", "-p", "uniffi-bindgen", "--", "generate",
    "--library", hostFfiLib.absolutePath,
    "--language", "kotlin",
    "--out-dir", outDir.absolutePath,
  )
  inputs.file(hostFfiLib)
  outputs.dir(outDir)
}

val buildAndroidNativeLibs = tasks.register<Exec>("buildAndroidNativeLibs") {
  description = "Cross-compiles vault-ffi for Android ABIs with 16 KB page alignment."
  val outDir = layout.buildDirectory.dir("generated/jniLibs").get().asFile
  doFirst { outDir.mkdirs() }
  workingDir(repoRoot)
  environment("PATH", cargoPath)
  environment("ANDROID_NDK_HOME", ndkHome)
  commandLine(
    listOf(cargoBin, "ndk", "-t", "arm64-v8a", "-t", "armeabi-v7a", "-t", "x86_64",
      "-o", outDir.absolutePath, "build", "--release", "-p", "vault-ffi"),
  )
  inputs.files(fileTree(repoRoot.resolve("crates")) { include("**/*.rs", "**/Cargo.toml") })
  inputs.file(repoRoot.resolve("Cargo.toml"))
  inputs.file(repoRoot.resolve("Cargo.lock"))
  inputs.file(repoRoot.resolve(".cargo/config.toml"))
  outputs.dir(outDir)
}

android {
  namespace = "com.yourdomain.durgo"
  compileSdk = 37
  ndkVersion = "30.0.16248370"
  ndkPath = ndkHome

  defaultConfig {
    applicationId = brandingPackageId
    minSdk = 24
    targetSdk = 37
    versionCode = 1
    versionName = "0.1.0"
    resValue("string", "app_name", brandingDisplayName)
    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
  }

  buildTypes {
    release {
      isMinifyEnabled = false
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  buildFeatures {
    compose = true
    buildConfig = true
    resValues = true
    aidl = false
    shaders = false
  }

  sourceSets {
    getByName("main") {
      kotlin.directories.add(layout.buildDirectory.dir("generated/uniffi").get().asFile.absolutePath)
      jniLibs.directories.add(layout.buildDirectory.dir("generated/jniLibs").get().asFile.absolutePath)
    }
  }

  packaging {
    resources {
      excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
  }
}

kotlin {
  jvmToolchain(17)
}

tasks.named("preBuild") {
  dependsOn(generateUniffiBindings, buildAndroidNativeLibs)
}
tasks.matching { it.name.startsWith("compile") && it.name.endsWith("Kotlin") }.configureEach {
  dependsOn(generateUniffiBindings)
}
tasks.matching {
  (it.name.contains("JniLibFolders") || it.name.contains("NativeLibs")) &&
    it.name != "buildAndroidNativeLibs"
}.configureEach {
  dependsOn(buildAndroidNativeLibs)
}

dependencies {
  val composeBom = platform(libs.androidx.compose.bom)
  implementation(composeBom)

  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  implementation(libs.androidx.activity.compose)
  implementation(libs.kotlinx.coroutines.android)

  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.compose.material3)
  debugImplementation(libs.androidx.compose.ui.tooling)

  implementation(libs.androidx.media3.exoplayer)
  implementation(libs.androidx.media3.ui)

  androidTestImplementation(composeBom)
  androidTestImplementation(libs.androidx.compose.ui)
  androidTestImplementation(libs.androidx.compose.material3)
  androidTestImplementation(libs.androidx.compose.ui.test.junit4)
  androidTestImplementation(libs.androidx.test.ext.junit)
  androidTestImplementation(libs.androidx.test.runner)
  androidTestImplementation(libs.androidx.test.espresso.core)
  debugImplementation(libs.androidx.compose.ui.test.manifest)

  // JNA AAR ships the Android native dispatch libraries used by UniFFI Kotlin bindings.
  implementation("${libs.jna.get().module}:${libs.jna.get().versionConstraint.requiredVersion}@aar")

  testImplementation(libs.junit)
}
