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

rootProject.name = "verify-authenticator"

include(":core")
include(":client-core")
include(":android-app")
include(":design-core")
include(":design-components")

project(":core").projectDir = file("libs/core")
project(":client-core").projectDir = file("libs/client-core")
project(":android-app").projectDir = file("clients/android-app")
