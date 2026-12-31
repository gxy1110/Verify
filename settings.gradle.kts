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

rootProject.name = "kotp-system"

include(":core")
include(":client-core")
include(":desktop-app")
include(":android-app")
include(":verifier-cli")

project(":core").projectDir = file("libs/core")
project(":client-core").projectDir = file("libs/client-core")
project(":desktop-app").projectDir = file("clients/desktop-app")
project(":android-app").projectDir = file("clients/android-app")
project(":verifier-cli").projectDir = file("verifier/cli")
include(":design-core", ":design-components")
