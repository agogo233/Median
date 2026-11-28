// Android library module — requires Android SDK to build (run in your env).
plugins { id("com.android.library"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.example.tsnetbridge"
    compileSdk = 34
    defaultConfig { minSdk = 26 }
}
dependencies {
    // Reference only. Median injects the gomobile AAR directly.
    implementation(files("../../out/tsnetbridge-release.aar"))
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("androidx.webkit:webkit:1.11.0")
}
