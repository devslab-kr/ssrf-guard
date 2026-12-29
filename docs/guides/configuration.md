# Configuration

Every option under `ssrf.guard.*`, with defaults and when to change them.

## Master switch

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.enabled` | `true` | Set to `false` to disable the entire starter. No beans registered; Spring Boot's stock `RestClient.Builder` handles outbound traffic unchanged. |

## Whitelist

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.exact-hosts` | `[]` | Exact-match host whitelist. Comparison is case-insensitive and IDN-normalized. Wildcards are not accepted here: use `suffixes`. |
| `ssrf.guard.suffixes` | `[]` | Suffix-match whitelist. `example.com` matches itself **and** any subdomain (`api.example.com`, `a.b.example.com`) on a label boundary — `badexample.com` does NOT match. `.example.com` and `*.example.com` are accepted as other spellings of `example.com` (they also match the bare domain). Any other wildcard (`api.*.com`, `*example.com`) fails startup with a message naming the entry. |

IDN normalization applies to the allowlist entries. The host of the **request URL** has to be one `java.net.URI` can read: write internationalized names in punycode (`https://xn--caf-dma.example.com/`), because a raw non-ASCII host is rejected as a URL without a host. Host names containing an underscore are rejected for the same reason and are not supported.

Both lists are empty by default. Empty whitelists mean **every outbound call is rejected with `Host not allowed`** — fail-closed. You must set at least one entry for the guard to permit anything.

```yaml
ssrf:
  guard:
    exact-hosts:
      - api.partner.com         # only that exact name
    suffixes:
      - partner-internal.com    # partner-internal.com and all its subdomains
```

## Scheme / port

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.allowed-schemes` | `["http", "https"]` | URL schemes the guard will permit. Set to `["https"]` to forbid plain HTTP. |
| `ssrf.guard.allowed-ports` | `[-1, 80, 443]` | TCP ports the guard will permit. **`-1` means "URI omitted the explicit port, default for the scheme applies"** — leaving it in is what permits the common `https://api.example.com/` (no explicit `:443`) form. |

```yaml
ssrf:
  guard:
    allowed-schemes: [ "https" ]    # https only
    allowed-ports:   [ -1, 443 ]    # default port or explicit 443
```

## Private-network blocking

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.block-private-networks` | `true` | DNS checks block private and local addresses, including local-use translation space. See the [security model](security-model.md#what-block-private-networks-blocks) for the ranges and adapter behavior. |

Turn off only if you intentionally need internal calls (e.g., service-to-service over a private subnet). It's the single most common config knob to accidentally re-enable SSRF — review every change that flips it.

## Redirect handling

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.follow-redirects` | `true` | When `true`, every 3xx hop is re-validated through the same scheme + DNS-resolver policy. When `false`, the client returns the redirect to the caller as-is and the request stops there. |

Disabling redirects is sometimes used as belt-and-suspenders security but it tends to break partner integrations that depend on `301 Moved Permanently` for HTTP→HTTPS upgrade.

## Timeouts

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.connect-timeout` | `5s` | Socket connect timeout. Standard Spring `Duration` parsing (`5s`, `500ms`, `PT5S`, etc.). |
| `ssrf.guard.read-timeout` | `10s` | Socket read timeout. |

Both apply to the clients the starter builds: the Apache HttpClient 5 based `RestClient` and `RestTemplate`, and the Reactor Netty connector behind `WebClient` (the read timeout is Reactor Netty's response timeout there). A connector or request factory you supply yourself keeps its own timeouts, and the Feign, OkHttp and JDK modules do not create a client, so set timeouts on yours.

The defaults are intentionally conservative — slow partner APIs can be a denial-of-service vector if the timeouts are unbounded. Tune up only as needed.

## Reserved

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.enable-additional-dns-caching` | `false` | Reserved for future use. Has no effect today — every request resolves DNS through `SafeDnsResolver` and the JVM-wide `networkaddress.cache.ttl` controls caching. |

## A complete example

```yaml title="application.yml"
ssrf:
  guard:
    enabled: true
    allowed-schemes: [ "https" ]
    allowed-ports: [ -1, 443 ]
    block-private-networks: true
    follow-redirects: true
    connect-timeout: 5s
    read-timeout: 10s
    exact-hosts:
      - api.stripe.com
      - hooks.slack.com
    suffixes:
      - partner.example.com
      - googleapis.com
```

A whitelist this size will keep almost any partner-integration-heavy service safe from SSRF.

## Feign

| Property | Default | Notes |
|---|---|---|
| `ssrf.guard.feign.preflight-dns-check` | `true` | With `block-private-networks` on, the Feign interceptor resolves the request host before the call and rejects it when any answer is a private or local address. Set to `false` to keep only the URL check for Feign, for example when your Feign clients call internal services by a resolvable name, while other clients keep the private-network filter. Names the JVM cannot resolve (load-balanced service ids) are never checked. |

This is a pre-flight check, not a pinned connection, and redirects followed by the underlying Feign client are not re-validated. See the [security model](security-model.md#what-ssrf-guard-does-not-do).

## LLM-adapter properties (v3.1+)

Two additional toggles control automatic wrapping of LLM tool beans. Both default to `true` — set to `false` to wrap selectively from your own code (via `SsrfGuardedToolCallbacks.wrap(...)` or `SsrfGuardedToolExecutors.wrap(...)`) without the `BeanPostProcessor` running.

| Key | Default | Effect |
|---|---|---|
| `ssrf.guard.springai.wrap-tool-callbacks` | `true` | Wraps every Spring AI `ToolCallback` **bean**. Not wrapped: `ToolCallbackProvider` beans, `@Tool` methods passed to `ChatClient` with `.tools(obj)`, and callbacks created inline. Wrap those with `SsrfGuardedToolCallbacks.wrap(...)`. Requires `ssrf-guard-springai` on the classpath. |
| `ssrf.guard.langchain4j.wrap-tool-executors` | `true` | Wraps every LangChain4j `ToolExecutor` **bean**. Not wrapped: a bean class with `@Tool` methods, because `AiServices` builds those executors internally. Pass `SsrfGuardedToolExecutors.wrap(map, policy)` to `AiServices.builder(...).tools(map)` instead. Requires `ssrf-guard-langchain4j` on the classpath. |
| `ssrf.guard.llm.scan-embedded` | `false` | **(v3.2+)** Also scan for `http(s)://` URLs buried **mid-sentence** inside tool-input strings (`"summarize http://169.254.169.254/ please"`) — the shape a prompt-injected instruction typically takes. By default only strings whose whole value is a URL are validated. Strictly additive but deliberately aggressive: URL-shaped text inside prose or code snippets is validated too, so non-allowlisted hosts there count as violations. Trailing prose punctuation is trimmed; balanced parentheses in paths (`/wiki/Foo_(bar)`) survive. |

```yaml
ssrf:
  guard:
    enabled: true
    exact-hosts:
      - api.partner.com
    springai:
      wrap-tool-callbacks: true     # default
    langchain4j:
      wrap-tool-executors: true     # default
    llm:
      scan-embedded: false          # default; true = catch mid-sentence URLs too
```

For manual (non-auto-wrap) use, pass the flag through `JsonToolInputGuard` directly:

```java
var guard = new JsonToolInputGuard(policy, /* throwOnViolation */ false, /* scanEmbedded */ true);
var safe = new SsrfGuardedToolCallback(rawCallback, guard);   // or SsrfGuardedToolExecutor
```

### What the tool-input scanner treats as a URL

- Any `scheme://authority` value and protocol-relative `//host`. `mailto:`, `urn:` and `data:` values are ignored.
- For `http`, `https`, `ws`, `wss` and `ftp`, also the spellings lenient clients accept: `http:/host`, `http:\\host`, `http:host`, surrounding whitespace of any kind, and a tab or newline inside the value.
- A URL behind a `url:` or `jar:` prefix, which `java.net.URL` unwraps: `url:http://host/` and `jar:http://host/lib.jar!/entry` are validated as `http://host/…`. The prefixes may be repeated or mixed, in any letter case.
- A URL-shaped value whose host cannot be read, or reads differently between parsers (a backslash before the path, as in `http://169.254.169.254\@api.example.com/`), is **blocked** with `blocked_host`. It is never skipped.
- Not collected: `file:/path` with a single slash, `\\host` written with backslashes only, and other wrapping schemes such as `view-source:` or `blob:`, which Java HTTP clients do not fetch.
