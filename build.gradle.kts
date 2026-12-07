import org.gradle.internal.os.OperatingSystem
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.KotlinPlatformType

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.dokka)
    `maven-publish`
}

allprojects {
    group = "fr.acinq.secp256k1"
    version = "0.26.0-SNAPSHOT"

    repositories {
        google()
        mavenCentral()
    }

    // JNI projects depend on the JVM artifact of this library with its published coordinates (secp256k1-kmp-jvm), which is also what
    // they will reference once published (a project dependency would be published as secp256k1-kmp, which maven cannot use).
    // In this build, these coordinates are resolved to the root project.
    configurations.configureEach {
        resolutionStrategy.dependencySubstitution {
            substitute(module("fr.acinq.secp256k1:secp256k1-kmp-jvm")).using(variant(project(":")) {
                // Without this, plain java projects may select a dokka variant of the root project.
                attributes { attribute(KotlinPlatformType.attribute, KotlinPlatformType.jvm) }
            })
        }
    }
}

kotlin {
    explicitApi()

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_1_8)
            // See https://jakewharton.com/kotlins-jdk-release-compatibility-flag/ and https://youtrack.jetbrains.com/issue/KT-49746/
            freeCompilerArgs.add("-Xjdk-release=1.8")
        }
    }

    java {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    // `target` is the suffix of the :native task that builds libsecp256k1 for this kotlin target.
    fun KotlinNativeTarget.secp256k1CInterop(target: String) {
        compilations["main"].cinterops {
            val libsecp256k1 by creating {
                includeDirs.headerFilterOnly(project.file("native/secp256k1/include/"))
                tasks[interopProcessingTaskName].dependsOn(":native:buildSecp256k1$target")
            }
        }
    }

    linuxX64 { secp256k1CInterop("Host") }
    linuxArm64 { secp256k1CInterop("LinuxArm64") }
    macosX64 { secp256k1CInterop("Host") }
    macosArm64 { secp256k1CInterop("Host") }
    iosX64 { secp256k1CInterop("Ios") }
    iosArm64 { secp256k1CInterop("Ios") }
    iosSimulatorArm64 { secp256k1CInterop("Ios") }
}

// Generates the JNI header for Secp256k1CFunctions.java in build/generated/jni.
// Run it after changing native methods and copy the result to jni/c/headers/java, which is what native builds use.
val generateHeaders by tasks.registering(JavaCompile::class) {
    group = "build"
    classpath = files()
    source = fileTree("src/jvmMain/java")
    destinationDirectory.set(layout.buildDirectory.dir("generated/jni-classes"))
    options.headerOutputDirectory.set(layout.buildDirectory.dir("generated/jni"))
}

// Linux targets are only built on Linux, where we can build libsecp256k1 for them.
allprojects {
    plugins.withId("org.jetbrains.kotlin.multiplatform") {
        afterEvaluate {
            val targets = when {
                OperatingSystem.current().isLinux -> listOf()
                else -> listOf("linuxX64", "linuxArm64")
            }.mapNotNull { kotlin.targets.findByName(it) as? KotlinNativeTarget }

            configure(targets) {
                compilations.all {
                    cinterops.all { tasks[interopProcessingTaskName].enabled = false }
                    compileTaskProvider { enabled = false }
                    tasks[processResourcesTaskName].enabled = false
                }
                binaries.all {
                    linkTaskProvider.configure {
                        enabled = false
                    }
                }

                mavenPublication {
                    val publicationToDisable = this
                    tasks.withType<AbstractPublishToMaven>().all { onlyIf { publication != publicationToDisable } }
                    tasks.withType<GenerateModuleMetadata>().all { onlyIf { publication.get() != publicationToDisable } }
                }
            }
        }
    }
}

allprojects {
    // Publication
    plugins.withId("maven-publish") {
        // Maven Central requires a javadoc jar: it contains the dokka documentation for projects that apply dokka, and is empty otherwise.
        val javadocJar = tasks.register<Jar>("javadocJar") {
            archiveClassifier.set("javadoc")
            duplicatesStrategy = DuplicatesStrategy.EXCLUDE
        }

        publishing {
            publications.withType<MavenPublication>().configureEach {
                version = project.version.toString()
                artifact(javadocJar)
                pom {
                    name.set("secp256k1 for Kotlin/Multiplatform")
                    description.set("Bitcoin's secp256k1 library ported to Kotlin/Multiplatform for JVM, Android, iOS & Linux")
                    url.set("https://github.com/ACINQ/secp256k1-kmp")
                    licenses {
                        license {
                            name.set("Apache License v2.0")
                            url.set("https://www.apache.org/licenses/LICENSE-2.0")
                        }
                    }
                    issueManagement {
                        system.set("Github")
                        url.set("https://github.com/ACINQ/secp256k1-kmp/issues")
                    }
                    scm {
                        connection.set("https://github.com/ACINQ/secp256k1-kmp.git")
                        url.set("https://github.com/ACINQ/secp256k1-kmp")
                    }
                    developers {
                        developer {
                            name.set("ACINQ")
                            email.set("hello@acinq.co")
                        }
                    }
                }
            }
        }
    }

    pluginManager.withPlugin("org.jetbrains.dokka") {
        afterEvaluate {
            val dokkaOutputDir = layout.buildDirectory.dir("dokka")

            dokka {
                moduleName = "secp256k1-kmp"
                dokkaPublications.html {
                    outputDirectory.set(dokkaOutputDir)
                    dokkaSourceSets {
                        configureEach {
                            val platformName = analysisPlatform.get().name
                            displayName.set(platformName)

                            perPackageOption {
                                matchingRegex.set(".*\\.internal.*") // will match all .internal packages and sub-packages
                                suppress.set(true)
                            }
                        }
                    }
                }
            }

            val deleteDokkaOutputDir by tasks.register<Delete>("deleteDokkaOutputDirectory") {
                delete(dokkaOutputDir)
            }

            tasks.named<Jar>("javadocJar") {
                dependsOn(deleteDokkaOutputDir, tasks.dokkaGenerate)
                from(dokkaOutputDir)
            }
        }
    }
}
