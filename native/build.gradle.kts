import com.android.build.api.variant.LibraryAndroidComponentsExtension
import org.gradle.internal.os.OperatingSystem

val includeAndroid = findProject(":jni:android") != null

if (includeAndroid) {
    evaluationDependsOn(":jni:android")
}

val currentOs = OperatingSystem.current()
val bash = "bash"
val CMAKE_DEFAULT_OPTS="-DBUILD_SHARED_LIBS=OFF -DSECP256K1_ENABLE_MODULE_ECDH=ON -DSECP256K1_ENABLE_MODULE_MUSIG=ON -DSECP256K1_ENABLE_MODULE_RECOVERY=ON -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_CTIME_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_BUILD_TESTS=OFF"

val buildSecp256k1 = tasks.register("buildSecp256k1") {
    group = "build"
    dependsOn("buildSecp256k1Host")
}

fun registerBuildSecp256k1(name: String, target: String) = tasks.register<Exec>(name) {
    group = "build"

    inputs.files(projectDir.resolve("build.sh"))
    outputs.dir(projectDir.resolve("build/$target"))

    workingDir = projectDir
    environment("TARGET", target)
    environment("CMAKE_DEFAULT_OPTS", CMAKE_DEFAULT_OPTS)
    commandLine(bash, "-l", "build.sh")
}

registerBuildSecp256k1(
    "buildSecp256k1Host",
    when {
        currentOs.isLinux -> "linux"
        currentOs.isMacOsX -> "darwin"
        currentOs.isWindows -> "mingw"
        else -> error("Unsupported OS $currentOs")
    }
)

// linux arm64 is cross-compiled on a linux x64 host
registerBuildSecp256k1("buildSecp256k1LinuxArm64", "linuxArm64").configure {
    onlyIf { currentOs.isLinux }
}

tasks.register<Exec>("buildSecp256k1Ios") {
    group = "build"

    onlyIf { currentOs.isMacOsX }

    inputs.files(projectDir.resolve("build-ios.sh"))
    outputs.dirs(projectDir.resolve("build/ios"), projectDir.resolve("build/iosSimulator"))

    workingDir = projectDir
    environment("CMAKE_DEFAULT_OPTS", CMAKE_DEFAULT_OPTS)
    commandLine(bash, "build-ios.sh")
}

if (includeAndroid) {
    val androidArchs = listOf("x86_64", "x86", "arm64-v8a", "armeabi-v7a")
    // The NDK configured in :jni:android, which builds the JNI library with the libsecp256k1 builds below.
    val ndkDirectory = project(":jni:android").extensions.getByType<LibraryAndroidComponentsExtension>().sdkComponents.ndkDirectory

    val buildSecp256k1AndroidArchs = androidArchs.map { arch ->
        tasks.register<Exec>("buildSecp256k1Android$arch") {
            group = "build"

            inputs.files(projectDir.resolve("build-android.sh"))
            outputs.dir(projectDir.resolve("build/android-$arch"))

            workingDir = projectDir

            environment("ARCH", arch)
            environment("CMAKE_DEFAULT_OPTS", CMAKE_DEFAULT_OPTS)
            doFirst { environment("ANDROID_NDK", ndkDirectory.get().asFile) }
            commandLine(bash, "build-android.sh")
        }
    }

    tasks.register("buildSecp256k1Android") {
        group = "build"
        dependsOn(buildSecp256k1AndroidArchs)
    }

    buildSecp256k1 { dependsOn("buildSecp256k1Android") }
}

tasks.register<Delete>("clean") {
    group = "build"
    delete(projectDir.resolve("build"))
}
