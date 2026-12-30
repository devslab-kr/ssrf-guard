# Changelog

The full changelog with anchored links is published at
**<https://ssrf-guard.devslab.kr/changelog/>** ([한국어](https://ssrf-guard.devslab.kr/ko/changelog/)).

The source of truth for the entries below is [docs/changelog.md](docs/changelog.md) — please update there.

## [Unreleased]

## [4.1.0] — Fixes for redirect, URL-parsing and private-range bypasses

> **Spring Boot 3 users:** these fixes are in the 4.x line only. `3.3.1` does not contain them.

### Security

- **OkHttp: redirects bypassed the guard.** `SsrfGuardOkHttpInterceptor` is an application interceptor and OkHttp follows redirects below it, so only the first request was validated. OkHttp also never calls `Dns` for an IP-literal host, so a redirect from an allowlisted host to `http://169.254.169.254/` or `http://127.0.0.1/` was followed unchecked. Build clients with the new `SsrfGuardOkHttp.harden(builder, policy)`: it disables OkHttp's own redirect following, follows redirects in the interceptor with every hop validated before connecting (method rewriting, cross-origin credential stripping and a five-hop limit as in the JDK adapter), wraps the `Dns`, and adds `SsrfGuardSocketFactory`, a connect-time check that refuses private addresses even for IP literals. Existing `addInterceptor(new SsrfGuardOkHttpInterceptor(policy))` clients that still follow redirects now fail with `blocked_redirect` when a followed hop breaks the policy, and log a one-time warning; that check runs after the hop was requested, so move to `harden`.
- **Feign: the interceptor validated the wrong URL and skipped what it could not parse.** With an absolute URL passed as a `URI` method parameter, Feign ignores the static target, but the interceptor validated `target + url`, which could read as the allowlisted host while the request went elsewhere. A URL that failed to parse was let through. The interceptor now validates the URL Feign sends and blocks an unparseable one with `blocked_other`.
- **Tool-input scanner: URL-shaped values `java.net.URI` cannot read were skipped.** `http://169.254.169.254\@api.example.com/` and similar are now blocked with `blocked_host`. A backslash before the path is refused outright, because parsers disagree on which host it names.
- **Tool-input scanner: lenient URL spellings were not collected.** `http:/host`, `http:\\host`, `http:host`, leading or trailing Unicode whitespace and control characters, and a tab or newline inside the value are now normalized and validated for `http`, `https`, `ws`, `wss` and `ftp`, in whole-value and `scan-embedded` scanning. `mailto:`, `urn:` and `data:` stay ignored.
- **Tool-input scanner: a URL behind a `url:` or `jar:` prefix was not collected.** `java.net.URL` drops a leading `url:` and its `jar:` handler downloads the archive named before `!/`, so `url:http://169.254.169.254/latest` and `jar:http://169.254.169.254/x.jar!/` reached the inner host from a tool that passes its argument to `new URL(...)`. Both prefixes are now unwrapped, any number of times and in any letter case, and the inner URL is validated. Whole-value scanning missed these; `scan-embedded` already found the inner `http://`.
- **Private-network filter:** `240.0.0.0/4`, `192.0.0.0/24` and IPv4-translated IPv6 (`::ffff:0:a.b.c.d`) are now classified as non-public.

### Added

- `SsrfGuardOkHttp.harden(...)`, `SsrfGuardSocketFactory`, `SsrfGuardConnectBlockedException`, a redirect-following `SsrfGuardOkHttpInterceptor(policy, followRedirects, maxRedirects)` constructor, and a `SsrfGuardOkHttpDns` constructor that filters the answers of an existing `Dns`.
- Feign pre-flight DNS check: with `block-private-networks` on, the interceptor resolves the request host and rejects private answers. `ssrf.guard.feign.preflight-dns-check=false` turns only this off. It is not pinned to the connection and does not cover redirects.

### Changed

- **Behavior change (Feign):** because of the pre-flight check, a Feign client whose target resolves to a private address is now blocked under the default `block-private-networks=true`. Set `ssrf.guard.feign.preflight-dns-check=false` for clients that call internal services on purpose.
- **Behavior change (allowlist):** `ssrf.guard.suffixes` accepts `.example.com` and `*.example.com` as spellings of `example.com`. The first used to fail startup with an unhelpful error and the second was accepted but never matched. Any other wildcard, and any wildcard or leading dot in `ssrf.guard.exact-hosts`, now fails startup with a message naming the entry and the property; such entries could never match before.
- **Behavior change (WebClient):** the WebClient connector built by the starter applies `ssrf.guard.connect-timeout` and `ssrf.guard.read-timeout` (as the Reactor Netty response timeout). It previously ran with Reactor Netty's defaults: 30 seconds to connect and no response timeout. A streaming or slow call through that builder that takes longer than `read-timeout` (default 10 seconds) to start responding now fails with a timeout; raise `ssrf.guard.read-timeout` for such clients.
- **Behavior change (tool-input scanner):** a whole string value that starts with `http:`, `https:`, `ws:`, `wss:` or `ftp:` is now read as a URL even without the two slashes, so a non-URL argument such as `http:cache-key` is reported as blocked. A scheme followed by a plain space and no `@` (`HTTP: The Definitive Guide`) stays ignored as prose.
- A tool-input violation reports the normalized URL in the `url` field when the input used a lenient spelling, and the inner URL when it was behind a `url:` or `jar:` prefix.

### Fixed

- A DNS label longer than 63 characters made `UrlPolicy.validate` throw `IllegalArgumentException`. It is now an ordinary `blocked_host` `SsrfGuardException` with the usual metric and log line, and the DNS guards report it as `UnknownHostException`.
- The Spring AI and LangChain4j tool-wrapping `BeanPostProcessor` beans are static and resolve the policy lazily. They used to force `UrlPolicy`, the metrics bean and the `MeterRegistry` to be created before other post-processors were registered.
- `scan-embedded` scan time grew with the square of the argument length: a 40,000-character argument with no URL in it took about 20 seconds and held the tool-call thread. The scheme scan, the trimming of trailing brackets and punctuation, and the bracketed form of an embedded `//[host]` now read each character a bounded number of times; 200,000 characters scan in well under a second. What is and is not collected is unchanged, except that an embedded `//[...]` whose bracket holds more than 255 characters is no longer collected (no address literal is that long).

### Documentation

- State which tool registration styles are wrapped automatically: `ToolCallback` beans for Spring AI, `ToolExecutor` beans for LangChain4j. The LangChain4j Javadoc wrongly said `@Tool` bean classes were wrapped.
- Document Feign's limits (redirects not re-validated, no connection pinning), the request-URL host limits (punycode required, underscore host names unsupported), and correct the roadmap's statement that an OkHttp redirect could not reach an internal address.

## [4.0.0] — Spring Boot 4 migration and HTTP client updates

### Compatibility

- **Breaking change** All modules target Java 21, Spring Boot 4.2.1 and Spring Framework 7.1.1. Keep Spring Boot 3 applications on `3.x`.
- The optional integrations use Spring Cloud 2026.0.1 and Spring AI 2.1.1. Tool input validation uses Jackson 3 and preserves the structured error response.

### Changed

- Use the dedicated Boot 4 client modules to apply the guard to managed RestClient, RestTemplate and WebClient builders. DNS filtering with WebClient requires the guard-configured Reactor Netty connector.
- Apply the configured connection timeout through the Apache HttpClient 5 connection manager and the read timeout through the Spring request factory.

## [3.3.1] — IPv6 address classification and JDK HTTP redirects

### Security

- Recheck embedded IPv4 addresses in well-known NAT64 and IPv4-compatible
  addresses and both endpoints in Teredo. The local-use translation prefix
  is blocked as a whole, including translations to public destinations.
  Embedded multicast addresses now follow the same policy as ordinary IPv4.

### Fixed

- The JDK HTTP wrapper passes only the final response to the caller's
  body handler. It closes intermediate streams without waiting for the
  response body to finish, including on rejected hops.
- Only 301, 302, 303, 307 and 308 with a nonblank Location trigger a JDK
  HTTP redirect. The documentation now describes the existing
  `BLOCKED_REDIRECT` error when `maxRedirects` is zero.
- Hostnames, schemes and scheme metric tags now use locale-independent
  case conversion.

## [3.3.0] — Redirect-hop parity and scanner scheme coverage

### Security

- **Redirect hops now get the same checks as the first request.** Each adapter previously improvised what to re-validate on a hop, and they disagreed: `httpclient5` re-checked the scheme and re-ran DNS but not port, userinfo or IP-literal rules; `jdkhttp` re-checked **nothing**, because the JDK client follows redirects internally and gives no hook. A redirect off an allowlisted host is the shape SSRF actually takes, so a hop with a weaker check than the first request is a hole with extra steps.

    New `RedirectGuard` in core is the single definition of what a hop must pass — the full `UrlPolicy`, re-thrown as `blocked_redirect`. The loop itself cannot move to core the way it does in the JS sibling, because on the JVM each client owns its own redirect loop; the *decision* does.

    `SsrfGuardedHttpClient` (jdkhttp) now follows and re-validates redirects itself, with fetch-specification semantics matching the JS sibling: `303` (and `301`/`302` on `POST`) downgrade to `GET` and drop the body, credential headers are stripped when a hop crosses an origin, and `maxRedirects` (default 5) bounds the chain.

    `SafeRedirectStrategy` (httpclient5) takes the `UrlPolicy` and calls the same seam. The three-argument constructor is deprecated; it keeps the pre-3.3.0 scheme-only behaviour so existing code compiles.

    Found by the first JVM ↔ JS parity audit. **OkHttp is not covered by this change** — its `Dns` layer still re-checks the host allowlist and private IPs per hop, but scheme, port, userinfo and IP-literal rules are not re-applied. A network interceptor looked like the seam and is not one: OkHttp invokes it *after* the connection is established, so the request has already reached the internal host. Closing it properly needs the same loop treatment as jdkhttp and is tracked separately.

- **The LLM tool-input scanner no longer drops non-`http(s)` schemes and protocol-relative URLs at the collection stage.** `file://`, `ftp://`, `gopher://` and any other `scheme://` URL in tool input were filtered out *before* the policy ever saw them, so they passed the guard in silence rather than being rejected by `allowedSchemes`. Protocol-relative references (`//evil.example/x`), which inherit the caller's scheme at fetch time and are therefore real fetch targets, were not collected at all.

    Collection is now generous and the **policy decides** — the same correction made on the JS side in `@devslab/ssrf-guard-js` 0.2.0. `file://` and friends now yield `blocked_scheme`; `//host` is validated against the host allowlist as if it resolved to https. Schemes with no authority (`mailto:`, `urn:`, `data:`) are still ignored: they have no host to check and are not fetch surfaces.

    This is the same shape as the uppercase-scheme bypass fixed in 3.1.1 — a filter at the collection stage letting a URL skip validation entirely. Affects `ssrf-guard-springai` and `ssrf-guard-langchain4j`.

### Migration

**One breaking change, in `ssrf-guard-jdkhttp`.** `SsrfGuardedHttpClient` now requires a delegate built with `HttpClient.Redirect.NEVER` and throws `IllegalArgumentException` otherwise, because it follows and validates redirects itself. A delegate that follows them internally would bypass the policy on every hop — so this refuses loudly rather than acting as a guard that quietly does nothing.

`HttpClient.newHttpClient()` and `HttpClient.newBuilder().build()` are already `NEVER`, so most code is unaffected. If you passed `Redirect.NORMAL` or `ALWAYS`, drop it: you were getting no redirect validation at all, and you now get it from the wrapper.

Everything else drops in — `SafeRedirectStrategy`'s old constructor still compiles (deprecated), and the scanner change only rejects URLs the policy would always have rejected had it seen them.

## [3.2.0] — scanEmbedded: mid-sentence URL scanning for the LLM tool-input guard

### Added

- **`scanEmbedded` — mid-sentence URL scanning for the LLM tool-input guard.** Opt-in via a new `JsonToolInputGuard` constructor argument or `ssrf.guard.llm.scan-embedded` (default `false`): URLs buried mid-sentence inside tool-input strings (`"summarize http://169.254.169.254/ please"`) are extracted and validated. Ported from `@devslab/ssrf-guard-js` 0.5.0. Default behavior unchanged.

### Security

- **Tool-input URLs that `java.net.URI` cannot parse no longer skip validation.** Whole-string URLs with surrounding whitespace are trimmed before parsing, and URLs whose path contains `URI`-illegal characters (`/a[0]`) are re-validated on `scheme://authority` alone instead of being silently skipped. Affects `ssrf-guard-springai` and `ssrf-guard-langchain4j`.

### Migration

Drop in v3.2.0 — no consumer code changes; `scanEmbedded` is off by default. Full notes in [docs/changelog.md](docs/changelog.md#320--scanembedded-mid-sentence-url-scanning-for-the-llm-tool-input-guard).

## [3.1.1] — Fix uppercase-scheme bypass in the LLM tool-input guard

### Security

- **Uppercase-scheme bypass in the LLM tool-input guard fixed.** `JsonToolInputGuard` collected candidate URLs with a case-sensitive `http://` / `https://` prefix test, so an uppercase-scheme tool-input URL (`HTTP://169.254.169.254/…`) was never collected and skipped policy validation entirely — bypassing the host allowlist and IP-literal checks. Detection is now case-insensitive. Affects `ssrf-guard-springai` and `ssrf-guard-langchain4j`.

### Migration

Drop in v3.1.1 — no consumer code changes. If your app exposes an LLM tool that
takes a URL and you rely on `ssrf-guard-springai` / `ssrf-guard-langchain4j` to
screen tool input, upgrade to pick up the fix.

## [3.1.0] — LLM core extraction, LangChain4j, WebClient DNS gap, GraalVM hints

### Added

- New module **`ssrf-guard-llm`** — framework-agnostic JSON tool-input validator (`ToolInputGuard` + `JsonToolInputGuard`). Holds the URL detection + policy validation logic the adapter modules share.
- New module **`ssrf-guard-langchain4j`** — wraps LangChain4j `ToolExecutor`. Same defense as `-springai` for the other major Java LLM framework. Spring auto-wrap via `BeanPostProcessor`; `SsrfGuardedToolExecutors.wrap(...)` for non-Spring.
- **GraalVM native-image hints** via `META-INF/spring/aot.factories` in `-llm`. Adapter modules get free AOT support from Spring Boot 3.

### Changed

- `ssrf-guard-springai` refactored to a ~30-line thin adapter over `-llm`. Public API unchanged.
- Error payload backed by typed `SsrfBlockPayload` record (was `Map.of`). Same JSON wire shape; better AOT introspection.

### Fixed

- **WebClient DNS-time defense gap closed.** `SsrfGuardReactorAddressResolverGroup` filters reactor-netty's resolved IPs against the private/loopback ranges — closes the v3.0.x DNS-rebinding window WebFlux apps had.

Full notes in [docs/changelog.md](docs/changelog.md#310--llm-core-extraction-langchain4j-webclient-dns-gap-graalvm-hints).

## [3.0.1] — Fix metrics bean classpath gate

### Fixed

- `ClassNotFoundException: io.micrometer.core.instrument.MeterRegistry` when consumers don't have `micrometer-core` on the classpath. The metrics bean factory method declared `ObjectProvider<MeterRegistry>` as a parameter, and the JVM resolves parameter types at class load time even when `ObjectProvider` would handle the missing bean. Fixed by moving the Micrometer-backed metrics bean into a static inner `@Configuration` class gated by `@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")`, with a `NoOp` fallback in the outer autoconfig. Affected: `-restclient`, `-resttemplate` (via `-restclient`), `-webclient`, `-feign`, `-springai`. Full notes in [docs/changelog.md](docs/changelog.md#301--fix-metrics-bean-classpath-gate).

## [3.0.0] — Multi-module + LLM agent SSRF defense

Split into client-specific modules and added Spring AI Tool URL validation. Full notes in [docs/changelog.md](docs/changelog.md#300--multi-module--llm-agent-ssrf-defense).

### Added

- New modules: `ssrf-guard-resttemplate`, `ssrf-guard-webclient`, `ssrf-guard-feign`, **`ssrf-guard-springai`**, `ssrf-guard-jdkhttp`, `ssrf-guard-okhttp`.
- IP-literal host rejection (decimal, hex, octal, partial, IPv6).
- Userinfo (`user:pass@host`) rejection.
- IPv4-mapped IPv6 + 6to4 unmapping (catches `::ffff:10.0.0.5` and `2002:0a00::`).
- Micrometer metrics (`ssrf_guard_blocked_total`, `ssrf_guard_allowed_total`) auto-wired when `MeterRegistry` is on the classpath.
- Structured WARN logs on every block decision.

### Changed — BREAKING

- Package renames — `kr.devslab.ssrfguard.security.*` types split across `-core`, `-httpclient5`, `-restclient`. Full mapping in [docs/changelog.md](docs/changelog.md#300--multi-module--llm-agent-ssrf-defense).
- `SecurityException` → `SsrfGuardException` (still a `SecurityException` subclass).

## [2.0.0] — Rebrand to `kr.devslab:ssrf-guard`

### Changed

- **BREAKING — coordinate changed.** From `com.devs.lab:ssrf-guard-spring-boot-starter` to `kr.devslab:ssrf-guard`. The legacy artifact was never published to Maven Central, so v2.0.0 is the first proper Central release.
- **BREAKING — package renamed.** `devs.lab.ssrf.*` → `kr.devslab.ssrfguard.*`. Full mapping in [docs/changelog.md](docs/changelog.md#200--rebrand-to-krdevslabssrf-guard).
- **BREAKING — `SsrfGuardApplication` (the empty `@SpringBootApplication`) removed.** Vestigial scaffolding from the original Spring Initializr template.
- **Build system: Maven → Gradle 8.10** with Vanniktech maven-publish 0.30.0.
- **Release flow: semantic-release → tag-triggered Gradle publish.** A git tag matching `v[0-9]+.[0-9]+.[0-9]+` runs the release workflow.

### Added

- CI workflow (`build` + JaCoCo + Codecov).
- Docs site at https://ssrf-guard.devslab.kr/ (en + ko, mkdocs-material + i18n).
- Bilingual README (`README.md` / `README.ko.md`).
- Full test coverage replacing the placeholder `contextLoads()` — `NetUtilTest`, `SafeDnsResolverTest`, `SsrfGuardInterceptorTest`, `SsrfGuardAutoConfigurationTest`, `SsrfGuardIntegrationTest`.

Full migration notes in [docs/changelog.md](docs/changelog.md#200--rebrand-to-krdevslabssrf-guard).

## [1.1.0] — 2025-09-23

semantic-release rollup. Tagged but **never published to Maven Central**.

## [1.0.0] — 2025-09-23

Initial public release. Tagged but **never published to Maven Central**.

[Unreleased]: https://github.com/devslab-kr/ssrf-guard/compare/v4.1.0...HEAD
[4.1.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v4.1.0
[4.0.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v4.0.0
[3.1.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v3.1.0
[3.0.1]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v3.0.1
[3.0.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v3.0.0
[2.0.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v2.0.0
[1.1.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v1.1.0
[1.0.0]: https://github.com/devslab-kr/ssrf-guard/releases/tag/v1.0.0
