import com.android.build.api.dsl.KotlinMultiplatformAndroidLibraryTarget
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.targets.jvm.tasks.KotlinJvmTest
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeHostTest
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest

plugins {
    kotlin("multiplatform")
}

val includeAndroid = findProject(":jni:android") != null
if (includeAndroid) {
    apply(plugin = "com.android.kotlin.multiplatform.library")
}

kotlin {
    if (includeAndroid) {
        // The android plugin is applied conditionally, so there is no type-safe accessor for kotlin { android { } }.
        (this as ExtensionAware).extensions.configure<KotlinMultiplatformAndroidLibraryTarget>("android") {
            namespace = "fr.acinq.secp256k1.tests"
            compileSdk = libs.versions.android.compile.sdk.get().toInt()
            minSdk = libs.versions.android.min.sdk.get().toInt()
            compilerOptions {
                jvmTarget.set(JvmTarget.JVM_1_8)
            }
            // Device tests (androidDeviceTest) are part of the test source set tree: they include commonTest sources.
            withDeviceTestBuilder { sourceSetTreeName = "test" }.configure {
                instrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
            }
        }
    }

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_1_8)
            // See https://jakewharton.com/kotlins-jdk-release-compatibility-flag/ and https://youtrack.jetbrains.com/issue/KT-49746/
            freeCompilerArgs.add("-Xjdk-release=1.8")
        }
    }

    applyDefaultHierarchyTemplate()

    sourceSets {
        commonMain.dependencies {
            implementation(project(":"))
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.io.core)
            implementation(libs.kotlinx.serialization.json)
        }
        jvmMain.dependencies {
            implementation(project(":jni:jvm:all"))
        }
        if (includeAndroid) {
            androidMain.dependencies {
                implementation(project(":jni:android"))
            }
            getByName("androidDeviceTest").dependencies {
                implementation(kotlin("test-junit"))
                implementation(libs.androidx.test.junit)
                implementation(libs.androidx.test.espresso)
            }
        }
    }
    linuxX64()
    macosX64()
    macosArm64()
    iosX64()
    iosArm64()
    iosSimulatorArm64()
}

val testResources = projectDir.resolve("src/commonTest/resources")

tasks.withType<AbstractTestTask>().configureEach {
    testLogging {
        events("passed", "skipped", "failed", "standard_out", "standard_error")
        showExceptions = true
        showStackTraces = true
    }
}

tasks.withType<KotlinJvmTest>().configureEach {
    environment("TEST_RESOURCES_PATH", testResources)
}

tasks.withType<KotlinNativeHostTest>().configureEach {
    environment("TEST_RESOURCES_PATH", testResources)
}

tasks.withType<KotlinNativeSimulatorTest>().configureEach {
    environment("SIMCTL_CHILD_TEST_RESOURCES_PATH", testResources)
}
