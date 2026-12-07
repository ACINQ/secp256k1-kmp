plugins {
    id("com.android.library")
    id("org.jetbrains.dokka")
    `maven-publish`
}

// Kotlin is built into AGP: the JVM target is compileOptions.targetCompatibility.
kotlin {
    explicitApi()
}

dependencies {
    api("${project.group}:secp256k1-kmp-jvm:${project.version}")
}

android {
    namespace = "fr.acinq.secp256k1.jni"

    defaultConfig {
        compileSdk = libs.versions.android.compile.sdk.get().toInt()
        minSdk = libs.versions.android.min.sdk.get().toInt()
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        // Since AGP 9, this defaults to compileSdk, which would force applications that use this library to compile against the same SDK.
        aarMetadata {
            minCompileSdk = minSdk
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    externalNativeBuild {
        cmake {
            version = libs.versions.android.cmake.get()
            path("src/main/CMakeLists.txt")
        }
    }

    ndkVersion = libs.versions.android.ndk.get()

    publishing {
        singleVariant("release")
    }
}

tasks.matching { it.name.startsWith("configureCMake") }.configureEach {
    dependsOn(":native:buildSecp256k1Android")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("android") {
                artifactId = "secp256k1-kmp-jni-android"
                from(components["release"])
                val sourcesJar = tasks.register<Jar>("sourcesJar") {
                    archiveClassifier.set("sources")
                    from(android.sourceSets["main"].java.srcDirs)
                }
                artifact(sourcesJar)
            }
        }
    }
}
