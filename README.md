# ssrf-guard

<p align="center">
  <a href="https://devslab.kr/brand/open-source/"><img src=".github/assets/readme-header.png" alt="ssrf-guard O02 protected boundary mark" width="960"></a>
</p>

<!-- publisher:start -->
Open source by [데브스랩(DevsLab)](https://devslab.kr/).
<!-- publisher:end -->

Registry O02

**English** · [한국어](README.ko.md)

[Docs](https://ssrf-guard.devslab.kr/) · [Roadmap](docs/roadmap.md) · [Releasing](docs/releasing.md)

> SSRF (Server-Side Request Forgery) protection for the JVM — whitelist-based outbound HTTP guard with private-network blocking, redirect validation, TOCTOU mitigation, and **Spring AI tool URL validation** to close the LLM-agent SSRF surface.

[![Maven Central](https://img.shields.io/maven-central/v/kr.devslab/ssrf-guard.svg?label=Maven%20Central)](https://central.sonatype.com/artifact/kr.devslab/ssrf-guard)
[![CI](https://github.com/devslab-kr/ssrf-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/devslab-kr/ssrf-guard/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/devslab-kr/ssrf-guard/branch/main/graph/badge.svg)](https://codecov.io/gh/devslab-kr/ssrf-guard)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Java](https://img.shields.io/badge/Java-21+-orange.svg)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.2.x-green.svg)](https://spring.io/projects/spring-boot)

📖 **[Documentation → ssrf-guard.devslab.kr](https://ssrf-guard.devslab.kr/)**

> 💬 Questions, ideas, sharing your application? Head to [**devslab-examples Discussions**](https://github.com/devslab-kr/devslab-examples/discussions) — bilingual, maintained by the same folks who write the libraries.

## Runnable examples

The linked examples currently use Spring Boot 3 and SSRF Guard 3.x. For Boot 4 projects, use the 4.1.0 installation instructions below.

| Demo | Showcases |
| --- | --- |
| [`ssrf-guard-demo`](https://github.com/devslab-kr/devslab-examples/tree/main/ssrf-guard-demo) | RestClient + RestTemplate + WebClient all wired through one `UrlPolicy`. 15-pattern attack matrix endpoint, Micrometer metrics |
| [`ssrf-guard-springai-demo`](https://github.com/devslab-kr/devslab-examples/tree/main/ssrf-guard-springai-demo) | ⭐ LLM agent SSRF defense. Fake-LLM driver, no API key needed |
| [`ssrf-guard-feign-demo`](https://github.com/devslab-kr/devslab-examples/tree/main/ssrf-guard-feign-demo) | Spring Cloud OpenFeign `RequestInterceptor` integration |
| [`ssrf-guard-jdkhttp-demo`](https://github.com/devslab-kr/devslab-examples/tree/main/ssrf-guard-jdkhttp-demo) | `java.net.http.HttpClient` wrapper — no Spring dependency on the library itself |
| [`ssrf-guard-okhttp-demo`](https://github.com/devslab-kr/devslab-examples/tree/main/ssrf-guard-okhttp-demo) | OkHttp integration — also no Spring. Build the client with `SsrfGuardOkHttp.harden(...)` |

Full index at [github.com/devslab-kr/devslab-examples](https://github.com/devslab-kr/devslab-examples).

## Module matrix

Pick the module matching your HTTP client. The core (`ssrf-guard-core`) follows transitively.

| Module | Use case | Spring? |
|---|---|---|
| **`ssrf-guard`** | Meta artifact — RestClient + HttpClient5 (v2.0.0 back-compat) | ✅ |
| `ssrf-guard-restclient` | Spring 7 `RestClient` | ✅ |
| `ssrf-guard-resttemplate` | Spring `RestTemplate` | ✅ |
| `ssrf-guard-webclient` | Spring WebFlux `WebClient` — URL-time filter + reactor-netty DNS-time IP filter (v3.1+) | ✅ |
| `ssrf-guard-feign` | Spring Cloud OpenFeign | ✅ |
| `ssrf-guard-llm` 🧩 | Framework-agnostic JSON tool-input validator (v3.1+) — reused by the LLM adapters | — |
| **`ssrf-guard-springai`** ⭐ | Spring AI `ToolCallback` URL validation — thin adapter over `-llm` | ✅ |
| **`ssrf-guard-langchain4j`** ⭐ | LangChain4j `ToolExecutor` URL validation — same defense for the other Java LLM framework (v3.1+) | ✅ |
| `ssrf-guard-httpclient5` | Apache HttpClient 5 directly | — |
| `ssrf-guard-jdkhttp` | `java.net.http.HttpClient` | — |
| `ssrf-guard-okhttp` | OkHttp | — |

## What it does

Every outbound HTTP call from your service runs through a four-layer SSRF filter before a socket is ever opened:

1. **URL-time check (front line)** — scheme / host / port / IP-literal-form / userinfo rejected at the cheapest gate, before any DNS lookup. Catches the obfuscated-IP bypass class (`http://2130706433/` → `127.0.0.1`).
2. **DNS-time whitelist re-check** — same host policy applied a second time when the hostname is resolved.
3. **Private-network IP filter** — loopback, RFC-1918, link-local (incl. AWS metadata at `169.254.169.254`), CGNAT, IPv6 ULA, **IPv4-mapped IPv6 + 6to4 unmapping** (`::ffff:10.0.0.5` and `2002:0a00::` correctly classified as private).
4. **Redirect re-validation** — every 3xx hop runs through the same checks. An attacker can't whitelist `example.com` and then redirect to `169.254.169.254`.

The same `InetAddress` array the resolver validated is what HttpClient hands to `Socket.connect()` — TOCTOU window closed.

All four layers apply to the Apache HttpClient 5 based modules (`-restclient`, `-resttemplate`, `-httpclient5`). The other adapters cover what their client lets them reach:

| Module | URL check | DNS and private-IP filter | Redirect hops |
|---|---|---|---|
| `-restclient`, `-resttemplate`, `-httpclient5` | Yes | Yes, pinned to the connection | Re-validated |
| `-okhttp` via `SsrfGuardOkHttp.harden(...)` | Yes | Yes, plus a connect-time check that also covers IP literals | Re-validated before connecting |
| `-jdkhttp` | Yes | Pre-flight lookup, not pinned | Re-validated |
| `-webclient` | Yes | Yes with the Reactor Netty connector | Not followed by default |
| `-feign` | Yes | Pre-flight lookup, not pinned | **Not re-validated**: turn redirects off in the underlying client |

The [security model](https://ssrf-guard.devslab.kr/guides/security-model/) spells out each limit.

### OkHttp

```java
OkHttpClient client = SsrfGuardOkHttp
    .harden(new OkHttpClient.Builder(), urlPolicy)
    .build();
```

`harden` turns off OkHttp's own redirect following and installs the interceptor, the `Dns` guard and a connect-time socket check. Adding only `new SsrfGuardOkHttpInterceptor(urlPolicy)` to a client that follows redirects itself does not validate redirect hops before OkHttp requests them.

## Spring AI tool calls — the new SSRF surface

LLM agents that take URLs as tool arguments are SSRF vectors by default:

```java
@Tool("Fetch a URL")
String fetchUrl(String url) {
    return restClient.get().uri(url).retrieve().body(String.class);
    //          ↑ attacker controls the URL — one-line SSRF
}
```

`ssrf-guard-springai` wraps every `ToolCallback` so URL-shaped arguments are validated against the policy before the tool runs, and on rejection returns a structured error string the LLM can interpret and recover from.

```java
ToolCallback[] raw = ToolCallbacks.from(new MyTools());
ToolCallback[] safe = SsrfGuardedToolCallbacks.wrap(raw, urlPolicy);
```

Auto-config picks it up — any `@Bean ToolCallback` gets wrapped via a `BeanPostProcessor`.

Only `ToolCallback` beans are wrapped automatically. A `ToolCallbackProvider` bean, `@Tool` methods passed to `ChatClient` with `.tools(obj)`, and callbacks created inline never become `ToolCallback` beans, so wrap those yourself as shown above. The same holds for LangChain4j: `ToolExecutor` beans are wrapped, a bean class with `@Tool` methods handed to `AiServices` is not.

By default only tool-input strings whose whole value is a URL are validated. Set `ssrf.guard.llm.scan-embedded=true` to also catch URLs buried mid-sentence (`"summarize http://169.254.169.254/ please"`) — the shape a prompt-injected instruction typically takes. See the [configuration guide](https://ssrf-guard.devslab.kr/guides/configuration/) for the trade-off.

## Install

> For Spring Boot 4.2 and Java 21, use `4.1.0` for every `ssrf-guard` module. Use `3.3.1` for applications that remain on Spring Boot 3.5. The security fixes in `4.1.0` are not in `3.3.1`.

### Maven

```xml
<dependency>
    <groupId>kr.devslab</groupId>
    <artifactId>ssrf-guard</artifactId>
    <version>4.1.0</version>
</dependency>
```

### Gradle (Kotlin DSL)

```kotlin
implementation("kr.devslab:ssrf-guard:4.1.0")
```

> The aggregate artifact includes `-core`, `-httpclient5` and `-restclient`. If migrating from 2.x, also review the [package renames](CHANGELOG.md#300--multi-module--llm-agent-ssrf-defense).

## Configuration

```yaml
ssrf:
  guard:
    enabled: true                          # master switch
    allowed-schemes: [ "http", "https" ]
    allowed-ports:  [ -1, 80, 443 ]        # -1 = default port for the scheme
    block-private-networks: true
    reject-ip-literal-hosts: true          # NEW v3.0.0 — block http://127.0.0.1, http://2130706433, etc.
    reject-user-info: true                 # NEW v3.0.0 — block https://user:pass@host/...
    follow-redirects: true

    # Exact-match whitelist
    exact-hosts:
      - api.partner.com
      - billing.example.org

    # Suffix whitelist — `partner.com` covers `partner.com` AND any subdomain
    # of it, but not `badpartner.com` (label-boundary match).
    suffixes:
      - partner.com
      - example.org

    connect-timeout: 5s
    read-timeout: 10s
```

Once the starter is on the classpath every `RestClient` Spring Boot builds for you automatically picks up the policy — no extra wiring on the consumer side.

## Usage

```java
@Service
public class PartnerApi {

    private final RestClient client;

    public PartnerApi(RestClient.Builder builder) {
        this.client = builder.build();
    }

    public Customer fetch(long id) {
        // Whitelisted host → goes through. Anything not on the list throws
        // SecurityException before the connection is opened.
        return client.get()
                .uri("https://api.partner.com/customers/{id}", id)
                .retrieve()
                .body(Customer.class);
    }
}
```

What happens when the request isn't whitelisted:

```text
kr.devslab.ssrfguard.core.SsrfGuardException: Host not allowed: evil.com
    (reason=blocked_host, scheme=https, host=evil.com)
    at kr.devslab.ssrfguard.core.UrlPolicy.reject(...)
```

`SsrfGuardException extends SecurityException` — v2.0.0 `catch (SecurityException e)` code keeps working. Catch the new type to read `e.reason()` (a `BlockReason` enum: `blocked_host`, `blocked_private_ip`, `blocked_ip_literal`, `blocked_userinfo`, `blocked_scheme`, `blocked_port`, `blocked_redirect`).

## Observability (auto-wired with Micrometer)

```
ssrf_guard_blocked_total{reason="blocked_private_ip", scheme="http"} 42
ssrf_guard_allowed_total{scheme="https"} 13042
```

Plus a structured WARN log on every block:

```
WARN k.d.s.core.UrlPolicy : ssrf-guard: Host not allowed: evil.com (reason=blocked_host, scheme=https, host=evil.com)
```

Tags are bounded (`reason` is an enum, `scheme` is http/https) — Prometheus / Datadog / CloudWatch ingest happily.

## Performance

The interceptor's allowed-path cost is **~5 μs per request** (JMH, JDK 21) — **0.005% overhead** on a 100 ms remote API call, invisible in practice.

| Hot path | Avg cost | Notes |
|---|---:|---|
| `UrlPolicy.validate` allowed | ~5 μs | 99%+ of production traffic |
| `UrlPolicy.validate` blocked | 5-12 μs | Cheaper if early-exit (IP literal) than late-exit (whitelist) |
| `JsonToolInputGuard` small JSON | ~6 μs | LLM tool input with one URL |
| `JsonToolInputGuard` ~2 KB JSON | ~24 μs | RAG-augmented tool input with 3 URLs |

Full methodology, per-case numbers with stdev, and how to read them: see [`BENCHMARKS.md`](./BENCHMARKS.md). Reproduce yourself with `./gradlew :ssrf-guard-benchmarks:jmh`.

## What auto-configuration registers (RestClient module)

When `ssrf.guard.enabled=true` (the default), the RestClient autoconfig activates and registers:

- `SafeDnsResolver` — whitelist + private-IP filter, plugged into Apache HttpClient 5's connection manager
- `CloseableHttpClient` — built with the resolver wired in and (when redirects are enabled) a `SafeRedirectStrategy`
- `HttpComponentsClientHttpRequestFactory` — with configured connect/read timeouts
- `UrlPolicy` — the front-line URL-time gate (scheme, host, port, IP-literal, userinfo)
- `SsrfGuardClientHttpRequestInterceptor` — Spring `ClientHttpRequestInterceptor` that delegates to the policy
- `SsrfGuardMetrics` — Micrometer-backed when a `MeterRegistry` is present, no-op otherwise
- `RestClientCustomizer` (named `ssrfRestClientCustomizer`) — pins the factory + interceptor onto Spring Boot's auto-built `RestClient.Builder`

Each module has its own auto-config — `SsrfGuardRestTemplateAutoConfiguration`, `SsrfGuardWebClientAutoConfiguration`, `SsrfGuardFeignAutoConfiguration`, `SsrfGuardSpringAiAutoConfiguration`. They all reuse the same `UrlPolicy` and `SsrfGuardMetrics` beans. Every bean is `@ConditionalOnMissingBean`, so you can swap any piece.

## TypeScript / JavaScript sibling — ssrf-guard-js

The same security model, ported to the JS ecosystem as
[`@devslab/ssrf-guard-js`](https://www.npmjs.com/package/@devslab/ssrf-guard-js)
([repo](https://github.com/devslab-kr/ssrf-guard-js) ·
[docs](https://devslab-kr.github.io/ssrf-guard-js/)): URL-time validation
(`validateUrl`), a guarded fetch with DNS checks and optional `undici` socket
pinning (`safeFetch`, Node — the counterpart of this project's DNS-time
guards), a runtime-agnostic guarded fetch for Cloudflare Workers / browsers
(`guardedFetch`), and the LLM tool-input URL guard (`guardToolInputJson`) —
the JS counterpart of `-llm` / `-springai` / `-langchain4j`.

## Requirements (4.1.0)

- Java 21+
- Spring Boot 4.2.x (for Spring-based modules)
- Spring AI 2.1.x (for the `springai` module)
- Spring Cloud 2026.0.x (for the `feign` module)
- Apache HttpClient 5 (pulled in transitively by `-httpclient5`, `-restclient`, `-resttemplate`)

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

Built by [Devslab](https://devslab.kr) · Part of the [DevsLab open-source toolkit](https://github.com/devslab-kr).
