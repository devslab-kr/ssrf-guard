# 설정

`ssrf.guard.*` 의 모든 옵션 + 기본값 + 변경 시점.

## 마스터 스위치

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.enabled` | `true` | `false`로 두면 스타터 전체 비활성. 빈 등록 안 함; Spring Boot 기본 `RestClient.Builder`가 outbound 트래픽을 그대로 처리. |

## 화이트리스트

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.exact-hosts` | `[]` | 정확 일치 호스트 화이트리스트. case-insensitive + IDN 정규화. 와일드카드는 받지 않음: `suffixes`를 사용. |
| `ssrf.guard.suffixes` | `[]` | 서픽스 매치 화이트리스트. `example.com`은 자기 자신 **및** 라벨 경계의 서브도메인 (`api.example.com`, `a.b.example.com`) 매치 — `badexample.com`은 매치 안 됨. `.example.com`과 `*.example.com`은 `example.com`의 다른 표기로 받아들임(도메인 자체도 매치). 그 밖의 와일드카드(`api.*.com`, `*example.com`)는 해당 항목을 알려 주는 메시지와 함께 기동 실패. |

IDN 정규화는 허용 목록 항목에 적용됩니다. **요청 URL**의 호스트는 `java.net.URI`가 읽을 수 있어야 합니다. 변환하지 않은 비ASCII 호스트는 호스트 없는 URL로 거부되므로 국제화 도메인은 punycode로 쓰세요(`https://xn--caf-dma.example.com/`). 밑줄이 들어간 호스트 이름도 같은 이유로 거부되며 지원하지 않습니다.

둘 다 default empty. 비어 있으면 **모든 outbound 호출이 `Host not allowed`로 거부** — fail-closed. 가드가 무엇이라도 허용하려면 최소 하나의 entry 필요.

```yaml
ssrf:
  guard:
    exact-hosts:
      - api.partner.com         # 그 정확한 이름만
    suffixes:
      - partner-internal.com    # partner-internal.com과 모든 서브도메인
```

## 스킴 / 포트

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.allowed-schemes` | `["http", "https"]` | 허용 URL 스킴. `["https"]`로 두면 plain HTTP 금지. |
| `ssrf.guard.allowed-ports` | `[-1, 80, 443]` | 허용 TCP 포트. **`-1`은 "URI가 명시 포트 생략, 스킴 default 적용"** — 이걸 두는 게 `https://api.example.com/` (명시 `:443` 없음) 일반적인 형태 허용. |

```yaml
ssrf:
  guard:
    allowed-schemes: [ "https" ]    # https 만
    allowed-ports:   [ -1, 443 ]    # 기본 포트 또는 명시 443
```

## 사설망 차단

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.block-private-networks` | `true` | DNS 검사에서 사설·로컬 주소와 로컬 변환용 대역을 차단합니다. 검사하는 대역과 어댑터별 동작은 [보안 모델](security-model.md#block-private-networks)을 참고하세요. |

internal 호출이 의도적으로 필요할 때만 끄기 (예: private subnet의 서비스 간 통신). 실수로 SSRF를 재활성화시키는 가장 흔한 config knob — 변경마다 review.

## 리다이렉트 처리

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.follow-redirects` | `true` | `true`면 3xx 홉마다 동일 스킴 + DNS-resolver 정책 재검증. `false`면 클라이언트가 리다이렉트를 caller에 그대로 반환하고 거기서 종료. |

리다이렉트 비활성은 가끔 belt-and-suspenders 보안으로 사용되지만 HTTP→HTTPS 업그레이드를 위한 `301 Moved Permanently`를 의존하는 partner 통합을 깨는 경우 많음.

## 타임아웃

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.connect-timeout` | `5s` | 소켓 connect timeout. 표준 Spring `Duration` 파싱 (`5s`, `500ms`, `PT5S` 등). |
| `ssrf.guard.read-timeout` | `10s` | 소켓 read timeout. |

두 값은 스타터가 만드는 클라이언트에 적용됩니다. Apache HttpClient 5 기반 `RestClient`와 `RestTemplate`, 그리고 `WebClient` 뒤의 Reactor Netty 커넥터입니다(여기서 read timeout은 Reactor Netty의 응답 제한 시간). 직접 제공한 커넥터나 요청 팩토리는 자기 설정을 유지하고, Feign, OkHttp, JDK 모듈은 클라이언트를 만들지 않으므로 사용하는 클라이언트에 직접 설정하세요.

기본값이 의도적으로 보수적 — 타임아웃이 unbounded면 느린 partner API가 denial-of-service 벡터가 될 수 있음. 필요한 만큼만 늘림.

## 예약됨

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.enable-additional-dns-caching` | `false` | 향후 사용 예약. 현재 효과 없음 — 모든 요청이 `SafeDnsResolver`로 DNS 해석하고 JVM-wide `networkaddress.cache.ttl`이 caching 제어. |

## 전체 예시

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

이 정도 화이트리스트면 partner-integration이 많은 거의 모든 서비스를 SSRF에서 보호.

## Feign

| 속성 | 기본값 | 비고 |
|---|---|---|
| `ssrf.guard.feign.preflight-dns-check` | `true` | `block-private-networks`가 켜져 있으면 Feign 인터셉터가 호출 전에 요청 호스트를 조회해, 응답 중 하나라도 사설 또는 로컬 주소이면 거부. `false`로 두면 Feign에는 URL 검사만 남음. 예를 들어 Feign 클라이언트가 조회 가능한 이름으로 내부 서비스를 호출하면서 다른 클라이언트에는 사설망 필터를 유지하고 싶을 때 사용. JVM이 조회하지 못하는 이름(로드밸런싱 서비스 id)은 검사하지 않음. |

이 검사는 사전 조회이며 연결에 고정되지 않습니다. 하위 Feign 클라이언트가 따라가는 리다이렉트도 재검증하지 않습니다. [보안 모델](security-model.md)을 참고하세요.

## LLM 어댑터 properties (v3.1+)

LLM 툴 빈 자동 wrap을 제어하는 두 토글. 둘 다 기본 `true` — 자체 코드에서 (`SsrfGuardedToolCallbacks.wrap(...)` / `SsrfGuardedToolExecutors.wrap(...)`) 선별적으로 wrap하고 싶으면 `false`로 끔.

| 키 | 기본값 | 효과 |
|---|---|---|
| `ssrf.guard.springai.wrap-tool-callbacks` | `true` | Spring AI 모든 `ToolCallback` **빈** 자동 wrap. 감싸지 않는 것: `ToolCallbackProvider` 빈, `ChatClient`에 `.tools(obj)`로 넘긴 `@Tool` 메서드, 인라인으로 만든 콜백. 이런 경우 `SsrfGuardedToolCallbacks.wrap(...)`으로 직접 wrap. `ssrf-guard-springai` classpath 필요. |
| `ssrf.guard.langchain4j.wrap-tool-executors` | `true` | LangChain4j 모든 `ToolExecutor` **빈** 자동 wrap. 감싸지 않는 것: `@Tool` 메서드를 가진 빈 클래스(`AiServices`가 executor를 내부에서 만들기 때문). 대신 `SsrfGuardedToolExecutors.wrap(map, policy)` 결과를 `AiServices.builder(...).tools(map)`에 전달. `ssrf-guard-langchain4j` classpath 필요. |
| `ssrf.guard.llm.scan-embedded` | `false` | **(v3.2+)** 툴 입력 문자열 안에 **문장 중간**으로 묻힌 `http(s)://` URL(`"summarize http://169.254.169.254/ please"`)까지 추출·검증 — 프롬프트 인젝션 지시문이 취하는 전형적인 형태. 기본은 문자열 전체가 URL인 경우만 검증. 기존 탐지에 순수 추가되지만 의도적으로 공격적: prose나 코드 스니펫 속 URL 모양 텍스트도 정책 검증 대상이라, allowlist 밖 호스트는 위반으로 처리됨. 꼬리에 붙은 문장부호는 제거, 경로의 균형 잡힌 괄호(`/wiki/Foo_(bar)`)는 보존. |

```yaml
ssrf:
  guard:
    enabled: true
    exact-hosts:
      - api.partner.com
    springai:
      wrap-tool-callbacks: true     # 기본
    langchain4j:
      wrap-tool-executors: true     # 기본
    llm:
      scan-embedded: false          # 기본; true = 문장 중간 URL도 탐지
```

수동(자동 wrap 미사용) 사용 시에는 `JsonToolInputGuard`에 직접 플래그를 넘긴다:

```java
var guard = new JsonToolInputGuard(policy, /* throwOnViolation */ false, /* scanEmbedded */ true);
var safe = new SsrfGuardedToolCallback(rawCallback, guard);   // 또는 SsrfGuardedToolExecutor
```

### 툴 입력 스캐너가 URL로 보는 것

- 모든 `scheme://authority` 값과 프로토콜 상대 `//host`. `mailto:`, `urn:`, `data:` 값은 무시.
- `http`, `https`, `ws`, `wss`, `ftp`는 관대한 클라이언트가 받아 주는 표기도 포함: `http:/host`, `http:\\host`, `http:host`, 모든 종류의 앞뒤 공백, 값 안의 탭이나 줄바꿈.
- `java.net.URL`이 벗겨 내는 `url:` 또는 `jar:` 접두사 뒤의 URL. `url:http://host/`와 `jar:http://host/lib.jar!/entry`는 `http://host/…`로 검증. 접두사가 겹치거나 섞여도, 대소문자가 달라도 같음.
- URL 모양인데 호스트를 읽을 수 없거나 파서마다 다르게 읽히는 값(`http://169.254.169.254\@api.example.com/`처럼 경로 앞에 백슬래시가 있는 경우)은 `blocked_host`로 **차단**. 건너뛰지 않음.
- 수집하지 않는 것: 슬래시가 하나인 `file:/path`, 백슬래시만으로 쓴 `\\host`, 그리고 Java HTTP 클라이언트가 가져오지 않는 `view-source:`, `blob:` 같은 다른 감싸는 스킴.
