pluginManagement {
    repositories {
        google {
            content {
                // A failed Google Maven lookup can stop resolution before Maven Central.
                excludeGroupAndSubgroups("org.jetbrains.kotlin")
            }
        }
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

rootProject.name = "SottoAuthenticator"
include(":app")
