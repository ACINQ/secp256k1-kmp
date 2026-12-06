import org.gradle.internal.os.OperatingSystem

// This project builds the JNI libraries for desktop JVMs, and configures the :jni:jvm:<os> projects that publish them.
// It does not publish anything itself.
plugins {
    base
}

val currentOs = OperatingSystem.current()
val bash = if (currentOs.isWindows) "bash.exe" else "bash"

// Builds the JNI library for the given target into build/<target>.
fun registerBuildNative(name: String, target: String, buildSecp256k1: String) = tasks.register<Exec>(name) {
    group = "build"
    dependsOn(buildSecp256k1)

    inputs.files(projectDir.resolve("build.sh"), rootDir.resolve("jni/c"))
    outputs.dir(layout.buildDirectory.dir(target))

    workingDir = projectDir
    environment("TARGET", target)
    commandLine(bash, "build.sh")
}

val hostTarget = when {
    currentOs.isLinux -> "linux"
    currentOs.isMacOsX -> "darwin"
    currentOs.isWindows -> "mingw"
    else -> error("Unsupported OS $currentOs")
}
val buildNativeHost = registerBuildNative("buildNativeHost", hostTarget, ":native:buildSecp256k1Host")
val buildNativeLinuxArm64 = registerBuildNative("buildNativeLinuxArm64", "linuxArm64", ":native:buildSecp256k1LinuxArm64")
buildNativeLinuxArm64.configure { onlyIf { currentOs.isLinux } }

/**
 * Configures the `:jni:jvm:<name>` project as a java library published as `secp256k1-kmp-jni-jvm<suffix>`.
 * These libraries have no sources: they only embed JNI libraries, or depend on other libraries.
 */
fun publishedJar(name: String, artifactId: String, block: Project.() -> Unit) = project(":jni:jvm:$name") {
    apply(plugin = "java-library")
    apply(plugin = "maven-publish")

    configure<JavaPluginExtension> {
        // This sets the `org.gradle.jvm.version` attribute of the published artifact, which would otherwise be the version of the JDK used to build it.
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
        withSourcesJar()
    }

    configure<PublishingExtension> {
        publications.create<MavenPublication>("jvm") {
            this.artifactId = artifactId
            from(components["java"])
        }
    }

    block()
}

/**
 * Configures the `:jni:jvm:<os>` project, which publishes a jar that embeds the JNI libraries for this OS.
 * Each JNI library can only be built on its own OS: on other OSes, nothing is embedded and nothing is published.
 *
 * @param libs maps each build task to the library file it produces and to the resource directory it is loaded from (see [fr.acinq.secp256k1.jni.Secp256k1JniJvmLoader]).
 */
fun platformJar(os: String, isCurrentOs: Boolean, libs: List<Triple<TaskProvider<Exec>, String, String>>) = publishedJar(os, "secp256k1-kmp-jni-jvm-$os") {
    dependencies {
        "implementation"("${project.group}:secp256k1-kmp-jvm:${project.version}")
    }

    if (isCurrentOs) {
        tasks.named<ProcessResources>("processResources") {
            libs.forEach { (buildTask, file, resourceDir) ->
                from(buildTask) {
                    include(file)
                    into("fr/acinq/secp256k1/jni/native/$resourceDir")
                }
            }
        }
    } else {
        tasks.withType<AbstractPublishToMaven>().configureEach { enabled = false }
    }
}

platformJar(
    "darwin", currentOs.isMacOsX, listOf(
        Triple(buildNativeHost, "libsecp256k1-jni.dylib", "darwin"),
    )
)
platformJar(
    "linux", currentOs.isLinux, listOf(
        Triple(buildNativeHost, "libsecp256k1-jni.so", "linux-x86_64"),
        Triple(buildNativeLinuxArm64, "libsecp256k1-jni.so", "linux-aarch64"),
    )
)
platformJar(
    "mingw", currentOs.isWindows, listOf(
        Triple(buildNativeHost, "secp256k1-jni.dll", "mingw-x86_64"),
    )
)

// Depends on the JNI libraries for all supported OSes.
publishedJar("all", "secp256k1-kmp-jni-jvm") {
    dependencies {
        listOf("darwin", "linux", "mingw").forEach { "api"(project(":jni:jvm:$it")) }
    }
}
