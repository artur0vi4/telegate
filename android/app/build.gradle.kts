plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "io.github.artur0vi4.telegate"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.artur0vi4.telegate"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"

        ndk {
            // те же ABI, что собирает hev-socks5-tunnel
            abiFilters += listOf("armeabi-v7a", "arm64-v8a", "x86", "x86_64")
        }
    }

    // tun2socks (hev-socks5-tunnel) — git-подмодуль android/tun2socks;
    // libhev-socks5-tunnel.so содержит готовый JNI-слой (hev/htproxy/TProxyService).
    externalNativeBuild {
        ndkBuild {
            // подмодуль лежит рядом с app/, а не внутри него
            path = file("../tun2socks/Android.mk")
        }
    }

    signingConfigs {
        create("release") {
            storeFile = rootProject.file("keystore/release.jks")
            storePassword = project.findProperty("TELEGATE_KEYSTORE_PASSWORD") as String? ?: "telegate-public-build"
            keyAlias = "telegate"
            keyPassword = project.findProperty("TELEGATE_KEY_PASSWORD") as String? ?: "telegate-public-build"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(project(":engine"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
}
