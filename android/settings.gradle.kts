pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "telegate-android"

include(":engine")

// Модуль :app собирается только там, где есть Android SDK (CI или локальная
// машина с local.properties). Без SDK конфигурация Gradle проходит и доступны
// чистые JVM-тесты движка: `gradle :engine:test`.
val hasAndroidSdk = System.getenv("ANDROID_HOME") != null ||
        file("local.properties").exists()
if (hasAndroidSdk) {
    include(":app")
} else {
    logger.lifecycle("telegate-android: ANDROID SDK не найден — собирается только :engine (JVM-тесты)")
}
