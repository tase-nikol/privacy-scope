buildscript {
    // Kotlin 2.3 for AGP's built-in Kotlin: Ktor 3.6 is compiled with Kotlin 2.3.
    dependencies { classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.3.21") }
}
plugins {
    id("com.android.application") version "9.5.3" apply false
}
