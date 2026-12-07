pluginManagement {
    repositories {
        google {
            content {
                // A failed Google Maven lookup can stop resolution before Maven Central.
                excludeGroupAndSubgroups("org.jetbrains.kotlin")
            }
        }
        mavenCentral {
            providers.environmentVariable("SOTTO_MAVEN_CENTRAL_MIRROR").orNull?.let {
                url = uri(it)
            }
        }
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral {
            providers.environmentVariable("SOTTO_MAVEN_CENTRAL_MIRROR").orNull?.let {
                url = uri(it)
            }
        }
    }
}

rootProject.name = "SottoAuthenticator"
include(":app")
