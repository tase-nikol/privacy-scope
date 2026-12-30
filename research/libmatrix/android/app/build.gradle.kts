// Library versions under test. Pinned so a run is reproducible; the app also reports them at runtime.
val okhttpVersion = "5.5.1"
val conscryptVersion = "2.10.0"
val cronetVersion = "500.1.0"          // org.chromium.net:cronet-bundled (cronet-embedded is now an empty alias)
val playCronetVersion = "18.1.1"       // com.google.android.gms:play-services-cronet
val ktorVersion = "3.6.3"

plugins {
    id("com.android.application")
}

android {
    namespace = "app.privacyscope.libmatrix"
    compileSdk = 37

    defaultConfig {
        applicationId = "app.privacyscope.libmatrix"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
        buildConfigField("String", "OKHTTP_VERSION", "\"$okhttpVersion\"")
        buildConfigField("String", "CONSCRYPT_VERSION", "\"$conscryptVersion\"")
        buildConfigField("String", "CRONET_VERSION", "\"$cronetVersion\"")
        buildConfigField("String", "PLAY_CRONET_VERSION", "\"$playCronetVersion\"")
        buildConfigField("String", "KTOR_VERSION", "\"$ktorVersion\"")
    }
    buildFeatures { buildConfig = true }
    lint { abortOnError = false }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging { resources { excludes += setOf("META-INF/INDEX.LIST", "META-INF/*.kotlin_module", "META-INF/versions/9/OSGI-INF/MANIFEST.MF") } }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    implementation("com.squareup.okhttp3:okhttp:$okhttpVersion")
    implementation("org.conscrypt:conscrypt-android:$conscryptVersion")
    implementation("org.chromium.net:cronet-bundled:$cronetVersion")
    implementation("com.google.android.gms:play-services-cronet:$playCronetVersion")
    implementation("io.ktor:ktor-client-cio:$ktorVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}
