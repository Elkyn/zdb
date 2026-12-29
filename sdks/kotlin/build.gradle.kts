plugins {
    kotlin("jvm") version "2.0.21"
    kotlin("plugin.serialization") version "2.0.21"
    `maven-publish`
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

java {
    withSourcesJar()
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
    val libzdbDir = File(zdbRoot, "zig-out/lib")
    val libzdbArchive = File(libzdbDir, "libzdb.a")
    val libzdbShared = File(libzdbDir, if (isMac) "libzdb.dylib" else "libzdb.so")

    inputs.file(file("src/main/c/zdb_jni.c"))
    inputs.file(File(zdbRoot, "ffi/include/zdb.h"))
    inputs.file(libzdbArchive)
    if (libzdbShared.exists()) {
        inputs.file(libzdbShared)
    }
    outputs.file(outFile)

    doFirst {
        require(libzdbArchive.exists() || libzdbShared.exists()) {
            "Missing native libzdb archive in ${libzdbDir.absolutePath}. Run `zig build c-abi` from the repository root first."
        }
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
        "-L${libzdbDir.absolutePath}",
        "-lzdb",
        "-o",
        outFile.absolutePath,
    )
}

tasks.test {
    useJUnitPlatform()
    dependsOn("compileZdbJni")
    systemProperty("java.library.path", jniNativeLibDir.get().asFile.absolutePath)
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
    afterSuite(
        KotlinClosure2<org.gradle.api.tasks.testing.TestDescriptor, org.gradle.api.tasks.testing.TestResult, Unit>({ desc, result ->
            if (desc.parent == null) {
                println(
                    "Kotlin Gradle Test Summary: ${result.testCount} tests (${result.successfulTestCount} passed, ${result.failedTestCount} failed, ${result.skippedTestCount} skipped)"
                )
            }
        })
    )
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            groupId = project.group.toString()
            artifactId = "zdb-kotlin"
            version = project.version.toString()
            pom {
                name.set("ZDB Kotlin SDK")
                description.set("Embedded and remote offline-first Kotlin/JVM SDK for ZDB")
                url.set("https://github.com/ludoviclafole/zdb")
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                scm {
                    url.set("https://github.com/ludoviclafole/zdb")
                    connection.set("scm:git:git://github.com/ludoviclafole/zdb.git")
                    developerConnection.set("scm:git:ssh://git@github.com/ludoviclafole/zdb.git")
                }
            }
        }
    }
}
