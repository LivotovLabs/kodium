plugins {
    id("org.jetbrains.dokka") version "1.9.20"
    alias(libs.plugins.multiplatform)
    alias(libs.plugins.android.library)
    alias(libs.plugins.maven.publish)
}

kotlin {
    jvmToolchain(17)

    androidTarget {
        publishLibraryVariants("release")
        // Run commonTest on ART as well (connectedAndroidTest), not only on the JVM: the ACVP vectors and
        // the ratchet tests must pass where the library actually ships. Test-only; no effect on the artifact.
        @OptIn(org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi::class)
        instrumentedTestVariant.sourceSetTree.set(org.jetbrains.kotlin.gradle.plugin.KotlinSourceSetTree.test)
    }
    jvm()
    js {
        browser {
            testTask {
                useKarma {
                    useChromeHeadless()
                }
            }
        }
        nodejs {
            testTask {
                useMocha {
                    timeout = "600000ms"
                }
            }
        }
    }
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalWasmDsl::class)
    wasmJs { browser() }
    iosX64()
    iosArm64()
    iosSimulatorArm64()
    macosX64()
    macosArm64()
    linuxX64()
    mingwX64()

    sourceSets {
        commonMain.dependencies {
            implementation(kotlincrypto.hash.sha2)
            implementation(kotlincrypto.hash.sha3)
            implementation(kotlincrypto.macs.hmac.sha2)
            implementation(kotlincrypto.random.crypto.rand)
        }

        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotest.assertions.core)
            implementation(libs.kotest.property)
            implementation(libs.kotest.framework.api)
            implementation(libs.kotest.framework.engine)
            implementation(libs.kotlinx.coroutines.test)
        }

        androidInstrumentedTest.dependencies {
            implementation(libs.androidx.test.runner)
        }

        // Independent ML-KEM implementation for interoperability tests only; never part of the library.
        jvmTest.dependencies {
            implementation(libs.bouncycastle.bcprov)
        }

    }

    //https://kotlinlang.org/docs/native-objc-interop.html#export-of-kdoc-comments-to-generated-objective-c-headers
    targets.withType<org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget> {
        compilations["main"].compileTaskProvider.configure {
            compilerOptions {
                freeCompilerArgs.add("-Xexport-kdoc")
            }
        }
    }

}

android {
    namespace = "io.kodium"
    compileSdk = 35

    defaultConfig {
        minSdk = 21
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // The JVM test libraries (Kotest's engine pulls in coroutines-debug and byte-buddy) carry desktop-only
    // files that clash in the instrumented-test APK. The library itself depends on none of them.
    packaging {
        resources {
            excludes += setOf("win32-x86/**", "win32-x86-64/**", "META-INF/AL2.0", "META-INF/LGPL2.1", "META-INF/licenses/**")
        }
    }
}

mavenPublishing {
    publishToMavenCentral()
    coordinates("eu.livotov.labs", "kodium", "1.2.0")

    pom {
        name = "Kodium"
        description = "Pure Kotlin implementation of TweetNaCl and Double Ratchet with hybrid Post-Quantum (PQC) support. Zero native dependencies, 100% KMP. Secure your Android, iOS, JVM, Web, and Native apps with one library."
        url = "https://github.com/LivotovLabs/kodium"

        licenses {
            license {
                name = "Apache-2.0"
                url = "https://www.apache.org/licenses/LICENSE-2.0.txt"
            }
        }

        developers {
            developer {
                id = "LivotovLabs"
                name = "Livotov Labs Ltd."
                email = "labs@livotov.eu"
            }
        }

        scm {
            url = "https://github.com/LivotovLabs/kodium"
        }
    }

    if (project.hasProperty("signing.keyId") &&
        project.hasProperty("signing.password") &&
        (project.hasProperty("signing.secretKeyRingFile") || project.hasProperty("signing.key"))) {
        signAllPublications()
    }
}
