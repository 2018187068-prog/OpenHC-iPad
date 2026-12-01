plugins {
    kotlin("multiplatform")
}

// Resolution only: no task dependencies, cinterop, compiler or test execution.
// The owner build may retry this task solely for Maven Central HTTP 429.
tasks.register("resolveOwnerAppleDependencies") {
    group = "build setup"
    description = "Resolve current owner Apple target dependencies without building"
    doLast {
        val ownerConfigurations = configurations.filter {
            it.isCanBeResolved &&
                (it.name.startsWith("iosArm64") || it.name.startsWith("iosSimulatorArm64"))
        }.sortedBy { it.name }
        check(ownerConfigurations.map { it.name }.containsAll(
            listOf("iosArm64CInterop", "iosSimulatorArm64CInterop")
        )) { "Owner Apple cinterop dependency configurations missing" }
        ownerConfigurations.forEach { configuration ->
            logger.lifecycle("Resolving owner dependencies: ${configuration.name}")
            configuration.resolve()
        }
    }
}

kotlin {
    jvm()
    iosArm64()
    iosSimulatorArm64()

    targets.withType<org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget>().configureEach {
        val cryptoTargetName = name
        compilations.getByName("main").cinterops.create("openhcCrypto") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/openhc_crypto.def"))
            includeDirs(rootProject.file("native/crypto"))
            includeDirs(rootProject.file("native/dmsdp"))
            extraOpts("-libraryPath", rootProject.file("artifacts/crypto/$cryptoTargetName").absolutePath)
        }
        binaries.framework {
            baseName = "OpenHCBridge"
            isStatic = true
        }
    }

    sourceSets {
        commonMain.dependencies {
            // Exact version used by reference 8132399; common JSON DOM only,
            // no compiler plugin or new crypto implementation.
            implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")
        }
        jvmMain.dependencies {
            implementation("org.bouncycastle:bcprov-jdk18on:1.79")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
    }
}
