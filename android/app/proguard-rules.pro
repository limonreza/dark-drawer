# UniFFI/JNA use reflection and JNI registration; keep the generated bindings and JNA.
-keep class uniffi.** { *; }
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Callback { *; }
