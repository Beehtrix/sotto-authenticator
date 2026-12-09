pluginManagement {
    repositories {
        google {
            content {
                // A failed Google Maven lookup can stop resolution before Maven Central.
                excludeGroupAndSubgroups("org.jetbrains.kotlin")
            }
        }
        mavenCentral {
            // An empty or blank value must behave like an unset one: a shared shell
            // or CI configuration can export the optional mirror with no value, and
            // `uri("")` fails settings evaluation before any dependency is resolved.
            providers.environmentVariable("SOTTO_MAVEN_CENTRAL_MIRROR")
                .orNull?.trim()?.takeIf { it.isNotEmpty() }?.let { url = uri(it) }
        }
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral {
            providers.environmentVariable("SOTTO_MAVEN_CENTRAL_MIRROR")
                .orNull?.trim()?.takeIf { it.isNotEmpty() }?.let { url = uri(it) }
        }
    }
}

rootProject.name = "SottoAuthenticator"
include(":app")
