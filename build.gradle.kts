// Root build — no jar. All publishable artifacts live in subprojects.
plugins {
    id("io.spring.dependency-management") version "1.1.6" apply false
    id("com.vanniktech.maven.publish") version "0.30.0" apply false
}

// Aggregate test report — `./gradlew test` at the root runs every subproject's
// tests; this collects them into a single HTML/XML for CI convenience.
val rootGroup: String = providers.gradleProperty("GROUP").get()
val rootVersion: String = providers.gradleProperty("VERSION").get()

allprojects {
    group = rootGroup
    version = rootVersion
}

// Keep the published modules and JMH on one dependency set. Downstream
// applications may still manage their own versions through a Spring BOM.
subprojects {
    pluginManager.withPlugin("io.spring.dependency-management") {
        configure<io.spring.gradle.dependencymanagement.dsl.DependencyManagementExtension> {
            imports {
                mavenBom("org.springframework.boot:spring-boot-dependencies:3.5.16")
                mavenBom("org.springframework.cloud:spring-cloud-dependencies:2025.0.3")
                mavenBom("com.fasterxml.jackson:jackson-bom:2.21.10")
                mavenBom("org.apache.logging.log4j:log4j-bom:2.25.6")
            }
            dependencies {
                // Match the HttpCore line declared by the HttpClient parent.
                dependency("org.apache.httpcomponents.client5:httpclient5:5.6.6")
                dependency("org.apache.httpcomponents.core5:httpcore5:5.4.4")
                dependency("org.apache.httpcomponents.core5:httpcore5-h2:5.4.4")
            }
        }
    }
}

// Configuration shared across publishable subprojects. The benchmarks module
// is intentionally excluded — it has no publish target, JMH-generated source
// trips `-Werror`, and there are no tests so the jacoco wiring would fail.
configure(subprojects.filter { it.name != "ssrf-guard-benchmarks" }) {
    // All publishable subprojects share the same plugin set + Java toolchain.
    // The few subprojects that don't publish (currently just -benchmarks)
    // are filtered out above.
    apply(plugin = "java-library")
    apply(plugin = "jacoco")
    apply(plugin = "io.spring.dependency-management")
    apply(plugin = "com.vanniktech.maven.publish")

    // Repositories are pinned in settings.gradle.kts via
    // dependencyResolutionManagement (FAIL_ON_PROJECT_REPOS). Per-subproject
    // overrides would defeat the central pin.

    configure<JavaPluginExtension> {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(21))
        }
        // NOTE: don't call withSourcesJar() / withJavadocJar() here — the
        // Vanniktech maven-publish plugin adds them itself via its own task
        // names (`mavenPlainSourcesJar`, `mavenPlainJavadocJar`). Calling
        // both produces "multiple artifacts with the identical extension and
        // classifier" at publish time.
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        // -parameters keeps AOP-readable param names; -Xlint:all minus the
        // noisy classfile/processing/serial categories so -Werror stays
        // useful for real code issues.
        options.compilerArgs.addAll(listOf(
            "-parameters",
            "-Xlint:all,-classfile,-processing,-serial",
            "-Werror"
        ))
    }

    tasks.withType<Javadoc>().configureEach {
        options.encoding = "UTF-8"
        (options as StandardJavadocDocletOptions).apply {
            addBooleanOption("Xdoclint:none", true)
            addBooleanOption("html5", true)
            locale = "en_US"
        }
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        testLogging {
            events("passed", "skipped", "failed")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            showStandardStreams = false
        }
        systemProperty("file.encoding", "UTF-8")
        finalizedBy(tasks.named("jacocoTestReport"))
    }

    configure<JacocoPluginExtension> {
        toolVersion = "0.8.13"
    }

    tasks.named<JacocoReport>("jacocoTestReport").configure {
        dependsOn(tasks.named("test"))
        reports {
            xml.required.set(true)
            html.required.set(true)
            csv.required.set(false)
        }
    }

    // Note on javadoc jar filenames: Vanniktech's auto-generated javadoc jar
    // uses the archive base name `<project>-maven-javadoc`, producing files
    // like `ssrf-guard-core-maven-javadoc-X.Y.Z-javadoc.jar` locally. Renaming
    // via `mavenPlainJavadocJar.archiveBaseName` triggers a Gradle implicit-
    // dependency validation error against `generateMetadataFileForMavenPublication`,
    // which reads the jar to compute the .module checksum. We accept the
    // cosmetic local filename — the published Maven Central artifact uses
    // `mavenPublishing.coordinates(...)` and is named correctly there.

    afterEvaluate {
        // Same lesson as the api-log starter: subproject publications under
        // the Spring Boot BOM have no explicit dep versions, so Gradle's
        // module-metadata validator rejects them. `versionMapping {
        // allVariants { fromResolutionResult() } }` pins the BOM-resolved
        // versions into the generated .module + .pom so downstream consumers
        // don't need our BOMs at all.
        extensions.findByType<PublishingExtension>()?.apply {
            publications.withType<MavenPublication>().configureEach {
                versionMapping {
                    allVariants {
                        fromResolutionResult()
                    }
                }
            }
        }
    }
}
