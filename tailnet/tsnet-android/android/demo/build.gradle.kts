// Demo app module — requires Android SDK to build (run in your env).
plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.example.tsnetdemo"
    compileSdk = 34
    defaultConfig { applicationId = "com.example.tsnetdemo"; minSdk = 26; targetSdk = 34 }
    buildFeatures { viewBinding = false }
}
dependencies {
    implementation(project(":library"))
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
}
