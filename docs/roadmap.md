# Roadmap

[한국어](/ko/roadmap/)

What is done, what is queued, and what is deliberately not planned.
Started 2026-08-09.

Sibling: [`@devslab/ssrf-guard-js`](https://github.com/devslab-kr/ssrf-guard-js)
ships the same security model in JS/TS on its own version line — same
model, not the same release train.

## Current state

- Maven Central carries `3.3.1` for Spring Boot 3.5 with updated [IPv6 classification](guides/security-model.md).
- `4.1.0` targets Java 21 and Spring Boot 4.2. The [versioning policy](https://github.com/devslab-kr/.github/blob/main/.github/VERSIONING.md) keeps Boot 3 and Boot 4 releases separate.
- **Modules:** core, llm, seven HTTP-client adapters (RestTemplate,
  RestClient, WebClient, Feign, OkHttp, JdkHttp, HttpClient5), two LLM
  adapters (Spring AI, LangChain4j), plus benchmarks
- **Demos:** eight in [devslab-examples](https://github.com/devslab-kr/devslab-examples)

## Next

**Decide whether the 4.1.0 security fixes go to the Spring Boot 3 line.**
`3.3.1` does not contain them.

**OkHttp redirect hops: fixed in 4.1.0.**

3.3.0 gave every hop the same checks as the first request, through a
single core definition ([`RedirectGuard`](https://github.com/devslab-kr/ssrf-guard/blob/main/ssrf-guard-core/src/main/java/kr/devslab/ssrfguard/core/RedirectGuard.java)),
for `jdkhttp` and `httpclient5`. OkHttp was left out, and this page used to
describe what remained as narrow. That was wrong, and it is corrected here:

- The earlier text said the `Dns` layer re-checks the host allowlist and
  private IPs on every hop, so a redirect could not reach an internal
  address. **OkHttp does not call `Dns` for an IP-literal host.** A redirect
  from an allowlisted host to `http://169.254.169.254/` or
  `http://127.0.0.1/` was followed with no check from the interceptor or
  the `Dns` guard, in every release through 4.0.0. A redirect to a host
  name outside the allowlist was also followed when the `Dns` guard was not
  installed.
- **A network interceptor is not the seam.** OkHttp invokes those *after*
  the connection is established. An attempt failed with
  `SocketException: Network is unreachable` against a metadata address —
  the socket had already opened. For SSRF the connection *is* the attack,
  so that fix would have looked right in review and been wrong.
- The fix is the treatment `jdkhttp` got. `SsrfGuardOkHttp.harden(...)`
  disables OkHttp's own redirect following, the interceptor drives the loop
  and re-validates each hop through `RedirectGuard` before connecting, and
  a socket factory refuses private addresses at connect time so IP literals
  are covered whatever the resolver saw.
- Clients that only add `SsrfGuardOkHttpInterceptor` keep working, and a
  redirect hop that breaks the policy now fails the call when the response
  returns. That is after the hop was requested, so those clients should move
  to `harden`.

Still open after this: Feign has no connection-level seam at all (URL check
and a pre-flight DNS lookup only, redirects not re-validated), and the JDK
wrapper's DNS check is a pre-flight lookup rather than a pinned connection.
Both are documented in the [security model](guides/security-model.md).

Cross-library findings are tracked in the sibling's
[parity audit](https://github.com/devslab-kr/ssrf-guard-js/blob/main/docs/parity.md).

## Shipped

| Version | What |
| --- | --- |
| 4.1.0 | **Security:** OkHttp redirect hops, Feign URL validation, tool-input scanner spellings and private address ranges |
| 4.0.0 | Spring Boot 4 client auto-configuration, Jackson 3 and HTTP connection timeouts |
| 3.3.1 | IPv6 classification and JDK HTTP redirect checks |
| 3.3.0 | Redirect-hop parity via core `RedirectGuard`; the tool-input scanner stopped dropping non-`http(s)` schemes and protocol-relative URLs before the policy saw them. One breaking change — `SsrfGuardedHttpClient` requires a `Redirect.NEVER` delegate |
| 3.2.0 | `scanEmbedded` for the LLM tool-input guard; tool-input URLs `java.net.URI` cannot parse no longer skip validation |
| 3.1.1 | **Security:** uppercase-scheme bypass in the LLM tool-input guard |
| 3.1.0 | LLM core extraction, LangChain4j adapter, WebClient DNS gap, GraalVM hints |

Full notes in the [changelog](changelog.md).

## Standing practice

Not features, but things that should keep happening:

- **Walk the [parity checklist](https://github.com/devslab-kr/ssrf-guard-js/blob/main/docs/parity.md)
  whenever core logic changes here** — scanner collection, IP
  classification, redirect semantics, block reasons. Round 1 found
  divergences in both libraries, including two on this side that had let
  URLs skip validation entirely. Compare *behaviour*, not source: reading
  the two implementations side by side is how the 3.1.1 bypass survived
  review in both at once.
- **Follow [the release runbook](releasing.md)** — in particular, check
  the tag and Maven Central before assuming a version is unreleased.

## Not planned

- **Matching the JS sibling's feature set.** `maxBytes`, `checkUrl` and
  the policy helpers are JS-only so far. A JS-only feature is not a parity
  failure; a feature both sides have, implemented differently, is.
