# Developer Guide

This guide provides instructions for developers who want to contribute to Kodium or build it from source.

## Prerequisites

- **JDK 17 or higher** (The project uses JVM Toolchain 17).
- **Gradle** (The project uses the Gradle Wrapper provided in the root).
- **macOS** is required to build and test Apple-specific targets (iOS, macOS).

## Development Workflow

### Building the Project

To build the entire project and ensure all Kotlin Multiplatform targets are compiled:

```bash
./gradlew build
```

To build only the core library module:

```bash
./gradlew :kodium:assemble
```

### Running Tests

Kodium uses a comprehensive test suite across all supported platforms.

#### Run All Tests
To run tests across all configured platforms (JVM, JS, Android, Native):

```bash
./gradlew check
```

Before you rely on it, know its limits (tracked in [#19](https://github.com/LivotovLabs/kodium/issues/19)):
- **It is slow:** the full run takes more than two hours, mostly in the classical fuzz tests on iOS and JS.
- **Known timeout on Kotlin/Native:** `DoubleRatchetPropertyTest.testFuzzingAlternatingMessaging` exceeds its 600 s limit there.
- **JS browser tests:** `jsBrowserTest` needs a local ChromeHeadless.
- **Skipped targets:** targets the host cannot run are skipped. On a Mac that means Linux and Windows, and iOS x64 on Apple Silicon.

Before a release, run `jvmTest` and `iosSimulatorArm64Test` in full, plus the suites your change touches on JS, for example `./gradlew :kodium:jsNodeTest --tests "io.kodium.ratchet.PQRatchetV2Test"`.

#### Target-Specific Tests
You can run tests for specific platforms to save time during development:

- **JVM Only:** `./gradlew :kodium:jvmTest`
- **JS Only:** `./gradlew :kodium:jsTest`
- **iOS Simulator:** `./gradlew :kodium:iosSimulatorArm64Test`
- **Android:** `./gradlew :kodium:connectedDebugAndroidTest` runs the `commonTest` suite on ART (requires an emulator/device). The device must be unlocked: on an emulator with a screen lock that has not been unlocked since boot, the test app cannot start and the run hangs.

### Working with Post-Quantum Cryptography (PQC)
Most PQC-related logic is located in `io.kodium.core.fips203` and `io.kodium.ratchet`. Tests for these features are primarily in `PqcTest.kt`, `PQDoubleRatchetTest.kt`, `PQRatchetV2Test.kt` (ratchet v2) and `XWingTest.kt` (X-Wing, with the draft's vectors). `compat/` pins compatibility with sessions and messages from Kodium 1.0.0. `XWingBouncyCastleInteropTest` (JVM only) documents that BouncyCastle 1.80 implements an older X-Wing draft whose shared secrets differ.

---

## Documentation Management

The project documentation is split into a **Manual** (hand-written guides) and an **API Reference** (generated from code).

### 1. Manual Documentation
The manual is located in the `/docs` directory and is formatted for GitBook.
- **Location:** `docs/*.md` and subdirectories.
- **Table of Contents:** Managed via `docs/SUMMARY.md`.

### 2. API Documentation (Dokka)
API documentation is generated from KDoc comments in the source code using [Dokka](https://kotlinlang.org/docs/dokka-introduction.html).

#### Generate API Docs
To generate the Markdown (GFM) API documentation used by GitBook:

```bash
./gradlew :kodium:dokkaGfm
```

### 3. Updating the Docs Website
To update the documentation for publication:

1.  **Edit Manual:** Modify the `.md` files in `docs/` or update `docs/SUMMARY.md` if you added new pages.
2.  **Refresh API Docs:** Run the Dokka task and sync the output:
    ```bash
    ./gradlew :kodium:dokkaGfm
    mkdir -p docs/api
    cp -R kodium/build/dokka/gfm/* docs/api/
    ```
3.  **Commit:** Commit the changes to the `docs/` directory.

---

## Publishing to Maven Central

Kodium is published through the [Central Portal](https://central.sonatype.com/) with the `com.vanniktech.maven.publish` plugin (0.34.0, `publishToMavenCentral()`). The old OSSRH service (`oss.sonatype.org`) is no longer used.

### Prerequisites for Publishing

Set these properties in `~/.gradle/gradle.properties` (or as `ORG_GRADLE_PROJECT_*` environment variables). Never put them in the repository.

- `mavenCentralUsername` and `mavenCentralPassword`: a Central Portal **user token** (generate it at central.sonatype.com under your account), not your login.
- `signing.keyId`: the last 8 characters of your GPG key ID.
- `signing.password`: your GPG key passphrase.
- `signing.secretKeyRingFile`: the path to your `.gpg` keyring, or `signing.key` with the ASCII-armored private key.

### Publication Steps

1.  **Set the version:** `coordinates(...)` in the `mavenPublishing` block of `kodium/build.gradle.kts`. A release must not end with `-SNAPSHOT`. Update the version in `README.md` and `docs/getting-started/quick-start.md` too.
2.  **Test:** see [Running Tests](#running-tests). Publish from `main` at the merge commit, with a clean working tree.
3.  **Upload, sign and release in one step:**
    ```bash
    ./gradlew publishAndReleaseToMavenCentral --no-configuration-cache
    ```
    This uploads every target's publication (12 for 1.2.0) as one deployment and releases it once the Portal has validated it. A release on Maven Central cannot be withdrawn, so if the command fails, check the deployment at [central.sonatype.com/publishing/deployments](https://central.sonatype.com/publishing/deployments) before running it again.

    To check a deployment before it goes public, run `./gradlew publishAllPublicationsToMavenCentralRepository --no-configuration-cache` instead. It only uploads; you then press **Publish** on the deployment in the Portal.
4.  **Confirm it is live:** after validation, publishing usually takes 10 to 30 minutes. The release is live when this URL returns 200:
    ```bash
    curl -s -o /dev/null -w "%{http_code}\n" https://repo1.maven.org/maven2/eu/livotov/labs/kodium/<version>/kodium-<version>.pom
    ```
    Maven Central search and the README badge can take a few hours longer.
5.  **Tag and release on GitHub:** tag the merge commit `v<version>` and create a GitHub release whose notes are the README's release notes for that version.

*If you see "Configuration cache problems", keep `org.gradle.configuration-cache=false` in `gradle.properties` or pass `--no-configuration-cache`. Dokka is not compatible with Gradle's configuration cache.*

---

## Code Style & Standards

- **Pure Kotlin:** Do not introduce any JNI or C-interop dependencies.
- **KDocs:** All public APIs must be documented using KDoc. Use the `@Xexport-kdoc` flag (configured in `build.gradle.kts`) to ensure these comments are exported to Objective-C headers for iOS developers.
- **No-Ignore Tests:** Ensure all tests pass on all targets before submitting a PR.
