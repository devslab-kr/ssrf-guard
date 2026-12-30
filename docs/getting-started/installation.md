# Installation

For Spring Boot 4.2 and Java 21, use `4.1.0` for every `ssrf-guard` module. Use `3.3.1` for applications that remain on Spring Boot 3.5. The security fixes in `4.1.0` are not in `3.3.1`.

When migrating to Boot 4, align all `ssrf-guard` modules and use the injected `RestClient.Builder`, `RestTemplateBuilder` or `WebClient.Builder`. DNS filtering with WebClient requires Reactor Netty and the guard-configured connector. The optional integrations target Spring Cloud 2026.0 and Spring AI 2.1.

## Requirements (4.1.0)

- **Java 21+**
- **Spring Boot 4.2.x** (for the Spring-based modules)
- For Spring AI module: **Spring AI 2.1.x**
- For Feign module: **Spring Cloud 2026.0.x**

## Picking your module

ssrf-guard 3.0+ is split along HTTP-client boundaries — pick the module(s) matching what you actually use. Most consumers want just one.

=== "RestClient (Spring Boot 4.2 default)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    The meta artifact pulls in `-core`, `-httpclient5`, and `-restclient` — equivalent to the entire v2.0.0 surface.

=== "RestTemplate"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-resttemplate</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Wires the same `ClientHttpRequestInterceptor` and `HttpComponentsClientHttpRequestFactory` onto Spring Boot's `RestTemplateBuilder`. Pull in `-restclient` too if you use both.

=== "WebClient (WebFlux)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-webclient</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Wires an `ExchangeFilterFunction` onto the autoconfigured `WebClient.Builder`. Reactive — policy violations come back as `Mono.error(SsrfGuardException)`.

=== "Feign"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-feign</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Registers a `feign.RequestInterceptor` — Spring Cloud OpenFeign auto-applies it to every `@FeignClient`.

    The interceptor validates the URL Feign will actually send, including an absolute URL passed as a `URI` method parameter, and with `block-private-networks` on it resolves the host first and refuses private answers (`ssrf.guard.feign.preflight-dns-check=false` turns only that lookup off).

    !!! warning "Limits of an interceptor"
        Feign's interceptor is not its transport. The underlying client resolves the host again when it connects, so the DNS check is not pinned to the connection, and **redirects followed by that client are not re-validated**. Disable redirect following for guarded clients (`spring.cloud.openfeign.client.config.default.follow-redirects=false`).

=== "Spring AI tool calls"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-springai</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Wraps every `ToolCallback` bean with URL-argument validation. Only beans: a `ToolCallbackProvider` bean, `@Tool` methods passed to `ChatClient` with `.tools(obj)`, and callbacks created inline are not wrapped automatically, so wrap those with `SsrfGuardedToolCallbacks.wrap(...)`. The defining new SSRF surface — LLM agents that take a URL as a parameter and fetch it. v3.1+ delegates to `ssrf-guard-llm` (the framework-agnostic core); same public API.

=== "LangChain4j tool execution"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-langchain4j</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Same threat model as the Spring AI tab — different framework. Wraps every `ToolExecutor` bean. Useful when your LangChain4j tools are registered as `ToolExecutor` Spring beans (auto-wrapped by `BeanPostProcessor`). A bean class with `@Tool` methods is **not** wrapped, because `AiServices` builds those executors internally; for that style and for programmatic / non-Spring use, the `SsrfGuardedToolExecutors.wrap(...)` helpers cover the `AiServices.builder(...).tools(Map<ToolSpecification, ToolExecutor>)` shape.

=== "Custom tool dispatcher (no framework)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-llm</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    The framework-agnostic core. Use directly when you've built your own tool router (MCP server, internal RPC dispatcher, custom agent loop):

    ```java
    JsonToolInputGuard guard = new JsonToolInputGuard(urlPolicy);
    String violation = guard.checkOrFormatError(rawJsonInput);
    if (violation != null) return violation;   // structured JSON for the LLM
    // ... run the real tool
    ```

=== "Plain JDK HttpClient (no Spring)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-jdkhttp</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Use directly:
    ```java
    HttpClient safe = new SsrfGuardedHttpClient(HttpClient.newHttpClient(), urlPolicy);
    ```

=== "OkHttp (no Spring)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-okhttp</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    ```java
    OkHttpClient client = SsrfGuardOkHttp
        .harden(new OkHttpClient.Builder(), urlPolicy)
        .build();
    ```

    `harden` is the supported setup. It turns off OkHttp's own redirect following (`followRedirects(false)`, `followSslRedirects(false)`), adds the interceptor that follows redirects itself and validates every hop **before** connecting, wraps the `Dns`, and installs a socket factory that refuses private addresses at connect time. OkHttp never consults `Dns` for an IP-literal host, so that last layer is what covers literals. Call it last on the builder and do not re-enable redirects afterwards.

    Overloads take `blockPrivateNetworks`, `followRedirects` and `maxRedirects` (default 5). A builder that already has a custom `SocketFactory` is refused with an explanation.

    !!! warning "Adding only the interceptor is not enough"
        `new OkHttpClient.Builder().addInterceptor(new SsrfGuardOkHttpInterceptor(urlPolicy))` on a client that still follows redirects leaves redirect hops unchecked until OkHttp has already requested them. The interceptor then fails the call with `blocked_redirect` and logs a one-time warning, which limits the damage but does not prevent the request. Switch to `harden`.

!!! tip "Latest version"
    Confirm the release is available on [Maven Central](https://central.sonatype.com/artifact/kr.devslab/ssrf-guard).

!!! info "Coming from v2.0.0?"
    The aggregate coordinate remains `kr.devslab:ssrf-guard`. Choose the version that matches your Spring Boot line and review the [3.0 package renames](../changelog.md#300-multi-module-llm-agent-ssrf-defense).

## Minimal configuration

Whichever module you picked, the `ssrf.guard.*` keys are shared:

```yaml title="application.yml"
ssrf:
  guard:
    enabled: true                    # default — set to false to opt out
    suffixes:                        # at minimum, this — empty means "block everything"
      - api.partner.com
      - example.org
```

Without any whitelist entries the guard is in **fail-closed** mode — every outbound call gets `Host not allowed`. That's deliberate.

## Optional hardening (defaults are sane)

```yaml
ssrf:
  guard:
    reject-ip-literal-hosts: true    # default — block http://127.0.0.1, http://2130706433, etc.
    reject-user-info: true           # default — block https://user:pass@host/...
    block-private-networks: true     # default — filter loopback / RFC-1918 / link-local / metadata IPs at DNS time
    follow-redirects: true           # default — and re-validate every hop
    allowed-schemes: [https]         # tighter than the [http, https] default
    allowed-ports: [443]             # tighter than [-1, 80, 443]
```

## Optional observability

Pulling in `spring-boot-starter-actuator` gets you Micrometer metrics for free:

```
ssrf_guard_blocked_total{reason="blocked_private_ip", scheme="http"} 42
ssrf_guard_allowed_total{scheme="https"} 13042
```

The metric tags are bounded (`reason` is an enum, `scheme` is http/https) so Prometheus / Datadog / CloudWatch ingest happily.

## Verifying the install

For Spring Boot modules, the auto-config bean shows up in `--debug` output:

```bash
./gradlew bootRun --args='--debug' | grep -E 'SsrfGuard.*AutoConfiguration'
```

You should see at least one `matched:` line. Try a deliberately blocked URL — the response logs:

```
WARN  k.d.s.core.UrlPolicy : ssrf-guard: Host not allowed: evil.com (reason=blocked_host, scheme=https, host=evil.com)
```

Continue to the [Quickstart](quickstart.md) to see the guard in action against a real partner API, or [Security Model](../guides/security-model.md) for the full threat-model writeup.
