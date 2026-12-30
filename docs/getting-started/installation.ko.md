# 설치

Spring Boot 4.2와 Java 21에서는 모든 `ssrf-guard` 모듈에 `4.1.0`을 사용하세요. Spring Boot 3.5를 유지하는 프로젝트에는 `3.3.1`을 사용하세요. `4.1.0`의 보안 수정은 `3.3.1`에 들어 있지 않습니다.

Boot 4로 이관할 때는 모든 `ssrf-guard` 모듈의 버전을 맞추고 Boot가 주입한 `RestClient.Builder`, `RestTemplateBuilder` 또는 `WebClient.Builder`를 사용하세요. WebClient에서 DNS 검사를 사용하려면 Reactor Netty와 가드가 설정한 커넥터가 필요합니다. 선택 모듈은 Spring Cloud 2026.0과 Spring AI 2.1을 기준으로 검증합니다.

## 요구사항 (4.1.0)

- **Java 21+**
- **Spring Boot 4.2.x** (Spring 기반 모듈)
- Spring AI 모듈: **Spring AI 2.1.x**
- Feign 모듈: **Spring Cloud 2026.0.x**

## 모듈 선택

ssrf-guard 3.0+은 HTTP 클라이언트 경계로 분리되어 있습니다. 실제로 쓰는 모듈만 고르면 됩니다.

=== "RestClient (Spring Boot 4.2 기본)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    메타 아티팩트가 `-core`, `-httpclient5`, `-restclient`를 끌어옵니다 — v2.0.0 전체 surface와 동등.

=== "RestTemplate"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-resttemplate</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    `RestTemplateBuilder`에 동일한 `ClientHttpRequestInterceptor` + `HttpComponentsClientHttpRequestFactory`를 wiring. 둘 다 쓰면 `-restclient`도 추가.

=== "WebClient (WebFlux)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-webclient</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    자동설정된 `WebClient.Builder`에 `ExchangeFilterFunction` 추가. Reactive — 정책 위반은 `Mono.error(SsrfGuardException)`으로 옴.

=== "Feign"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-feign</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    `feign.RequestInterceptor` 등록 — Spring Cloud OpenFeign이 모든 `@FeignClient`에 자동 적용.

    인터셉터는 Feign이 실제로 보낼 URL을 검증합니다. `URI` 메서드 파라미터로 넘긴 절대 URL도 포함됩니다. `block-private-networks`가 켜져 있으면 호스트를 먼저 조회해 사설 주소 응답을 거부합니다(`ssrf.guard.feign.preflight-dns-check=false`로 이 조회만 끌 수 있음).

    !!! warning "인터셉터의 한계"
        Feign 인터셉터는 전송 계층이 아닙니다. 하위 클라이언트가 연결할 때 호스트를 다시 조회하므로 DNS 검사가 연결에 고정되지 않고, **그 클라이언트가 따라가는 리다이렉트는 재검증하지 않습니다**. 가드를 적용한 클라이언트는 리다이렉트 추적을 끄세요(`spring.cloud.openfeign.client.config.default.follow-redirects=false`).

=== "Spring AI 툴 콜"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-springai</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    모든 `ToolCallback` 빈을 URL 인자 검증으로 감쌈. 빈만 해당: `ToolCallbackProvider` 빈, `ChatClient`에 `.tools(obj)`로 넘긴 `@Tool` 메서드, 인라인으로 만든 콜백은 자동으로 감싸지 않으므로 `SsrfGuardedToolCallbacks.wrap(...)`으로 직접 감쌀 것. **LLM 에이전트가 URL을 받아 fetch하는 시나리오의 결정적인 새 SSRF 표면.** v3.1+는 내부적으로 `ssrf-guard-llm` (프레임워크-중립 코어)에 위임 — public API 동일.

=== "LangChain4j 툴 실행"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-langchain4j</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    Spring AI 탭과 동일한 위협 모델, 다른 프레임워크. 모든 `ToolExecutor` 빈을 wrap. LangChain4j 툴을 `ToolExecutor` Spring 빈으로 등록했을 때 `BeanPostProcessor`가 자동 처리. `@Tool` 메서드를 가진 빈 클래스는 `AiServices`가 executor를 내부에서 만들기 때문에 감싸지 **않음**; 그 방식과 프로그래매틱/비-Spring 사용에는 `SsrfGuardedToolExecutors.wrap(...)` 헬퍼가 `AiServices.builder(...).tools(Map<ToolSpecification, ToolExecutor>)` 형태 지원.

=== "커스텀 툴 dispatcher (프레임워크 없음)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-llm</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    프레임워크-중립 코어. 자체 툴 라우터 (MCP 서버, 내부 RPC dispatcher, 커스텀 에이전트 루프) 만든 경우 직접 사용:

    ```java
    JsonToolInputGuard guard = new JsonToolInputGuard(urlPolicy);
    String violation = guard.checkOrFormatError(rawJsonInput);
    if (violation != null) return violation;   // LLM에게 줄 구조화된 JSON
    // ... 진짜 툴 실행
    ```

=== "JDK HttpClient (Spring 없음)"

    ```xml
    <dependency>
        <groupId>kr.devslab</groupId>
        <artifactId>ssrf-guard-jdkhttp</artifactId>
        <version>4.1.0</version>
    </dependency>
    ```

    직접 사용:
    ```java
    HttpClient safe = new SsrfGuardedHttpClient(HttpClient.newHttpClient(), urlPolicy);
    ```

=== "OkHttp (Spring 없음)"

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

    `harden`이 지원하는 설치 방법입니다. OkHttp 자체의 리다이렉트 추적을 끄고(`followRedirects(false)`, `followSslRedirects(false)`), 리다이렉트를 직접 따라가며 **연결 전에** 홉마다 검증하는 인터셉터를 추가하고, `Dns`를 감싸고, 연결 시점에 사설 주소를 거부하는 소켓 팩토리를 설치합니다. OkHttp는 IP 리터럴 호스트에 `Dns`를 호출하지 않으므로 리터럴은 이 마지막 계층이 막습니다. 빌더에서 가장 마지막에 호출하고, 그 뒤에 리다이렉트를 다시 켜지 마세요.

    오버로드로 `blockPrivateNetworks`, `followRedirects`, `maxRedirects`(기본 5)를 지정할 수 있습니다. 이미 커스텀 `SocketFactory`가 있는 빌더는 이유를 설명하는 예외로 거부합니다.

    !!! warning "인터셉터만 추가하는 것으로는 부족합니다"
        리다이렉트를 스스로 따라가는 클라이언트에 `new OkHttpClient.Builder().addInterceptor(new SsrfGuardOkHttpInterceptor(urlPolicy))`만 적용하면 OkHttp가 리다이렉트 홉을 이미 요청한 뒤에야 검사가 이뤄집니다. 인터셉터가 그 호출을 `blocked_redirect`로 실패시키고 경고를 한 번 남겨 피해를 줄이지만 요청 자체를 막지는 못합니다. `harden`으로 바꾸세요.

!!! tip "최신 버전"
    [Maven Central](https://central.sonatype.com/artifact/kr.devslab/ssrf-guard)에서 설치할 버전의 발행 여부를 확인하세요.

!!! info "v2.0.0에서 올라온다면"
    메타 패키지 이름은 `kr.devslab:ssrf-guard`로 유지됩니다. 먼저 Spring Boot 호환 버전을 선택하고 [3.0의 패키지 변경](../changelog.ko.md#300-llm-ssrf)을 확인하세요.

## 최소 설정

어떤 모듈이든 `ssrf.guard.*` 키는 동일:

```yaml title="application.yml"
ssrf:
  guard:
    enabled: true                    # 기본값 — false로 끄면 가드 비활성화
    suffixes:                        # 최소한 이거 — 비어있으면 "모든 호스트 차단"
      - api.partner.com
      - example.org
```

화이트리스트 비워두면 **fail-closed** — 모든 외부 호출이 `Host not allowed`로 막힘. 의도된 동작입니다.

## 추가 하드닝 (기본값이 안전)

```yaml
ssrf:
  guard:
    reject-ip-literal-hosts: true    # 기본 — http://127.0.0.1, http://2130706433 등 차단
    reject-user-info: true           # 기본 — https://user:pass@host/... 차단
    block-private-networks: true     # 기본 — DNS 단계 사설/메타데이터 IP 필터
    follow-redirects: true           # 기본 — 매 hop 재검증
    allowed-schemes: [https]         # 기본 [http, https]보다 엄격
    allowed-ports: [443]             # 기본 [-1, 80, 443]보다 엄격
```

## 관찰성 (선택)

`spring-boot-starter-actuator`를 추가하면 Micrometer 메트릭이 무료:

```
ssrf_guard_blocked_total{reason="blocked_private_ip", scheme="http"} 42
ssrf_guard_allowed_total{scheme="https"} 13042
```

태그가 bounded (`reason`은 enum, `scheme`은 http/https) 라서 Prometheus / Datadog / CloudWatch에 문제 없이 적재됨.

## 설치 확인

Spring 모듈은 `--debug` 출력에 자동설정 이름이 보임:

```bash
./gradlew bootRun --args='--debug' | grep -E 'SsrfGuard.*AutoConfiguration'
```

`matched:` 라인이 최소 하나 보여야 정상. 의도적으로 차단되는 URL을 호출하면:

```
WARN  k.d.s.core.UrlPolicy : ssrf-guard: Host not allowed: evil.com (reason=blocked_host, scheme=https, host=evil.com)
```

다음은 [빠른 시작](quickstart.md)에서 실제 파트너 API로 동작 확인하기, 또는 위협 모델 전체는 [보안 모델](../guides/security-model.md).
