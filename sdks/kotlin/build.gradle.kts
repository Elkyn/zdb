plugins {
    kotlin("jvm") version "2.0.21"
    kotlin("plugin.serialization") version "2.0.21"
}

group = "dev.zdb"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation(kotlin("stdlib"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.3")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}

kotlin {
    jvmToolchain(17)
}

val zdbRoot = projectDir.parentFile.parentFile
val jniNativeLibDir = layout.buildDirectory.dir("native-lib")

tasks.register<Exec>("compileZdbJni") {
    group = "build"
    description = "Compiles zdb_jni.c against libzdb into a JNI shared library"
    val outDir = jniNativeLibDir.get().asFile
    val isMac = System.getProperty("os.name").lowercase().contains("mac")
    val libName = if (isMac) "libzdb_jni.dylib" else "libzdb_jni.so"
    val outFile = File(outDir, libName)
    val javaHome = System.getProperty("java.home")
    val osInclude = if (isMac) "darwin" else "linux"

    inputs.file(file("src/main/c/zdb_jni.c"))
    inputs.file(File(zdbRoot, "ffi/include/zdb.h"))
    outputs.file(outFile)

    doFirst {
        outDir.mkdirs()
    }

    commandLine(
        "clang",
        "-shared",
        "-fPIC",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I${File(zdbRoot, "ffi/include").absolutePath}",
        "-I$javaHome/include",
        "-I$javaHome/include/$osInclude",
        file("src/main/c/zdb_jni.c").absolutePath,
        "-L${File(zdbRoot, "zig-out/lib").absolutePath}",
        "-lzdb",
        "-o",
        outFile.absolutePath,
    )
}

tasks.test {
    useJUnitPlatform()
    dependsOn("compileZdbJni")
    systemProperty("java.library.path", jniNativeLibDir.get().asFile.absolutePath)
}
