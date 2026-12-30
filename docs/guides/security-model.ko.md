# 보안 모델

ssrf-guard는 4개의 독립적인 게이트로, 각각 다른 SSRF 우회를 차단합니다. 각 게이트가 무엇을 보장하고 어디서 한계가 있으며 무엇을 추가로 신경 써야 하는지 정리.

## 4개 게이트

| 게이트 | 시점 | 검증 | 실패 모드 |
|---|---|---|---|
| **`SsrfGuardInterceptor`** | DNS 전 | URL 스킴, 호스트 (whitelist 매치), 포트 | `SecurityException` |
| **`SafeDnsResolver`** (whitelist) | DNS 해석 시점 | 호스트 (whitelist 재매치) | `UnknownHostException` |
| **`SafeDnsResolver`** (IP 필터) | DNS 해석 시점 | 각 IP가 사설/loopback/link-local/multicast/CGNAT/benchmark/IPv6-ULA 아님 | 필터 후 남는 게 없으면 `UnknownHostException` |
| **`SafeRedirectStrategy`** | 모든 3xx에서 | 리다이렉트 타겟에 대해 스킴 + DNS resolver 재실행 | `RedirectException` |

게이트는 다른 게이트가 통과했더라도 각자 실행 — defense in depth. 공격자는 모든 레이어를 우회해야 outbound 호출에 성공.

## 화이트리스트를 두 번 체크하는 이유

순진한 "URL 한 번 체크하고 요청" 패턴에는 race condition이 있음:

1. 앱이 URL 파싱, 호스트 추출
2. 앱이 호스트 문자열로 화이트리스트 체크
3. 앱이 URL을 HTTP 클라이언트에 전달
4. HTTP 클라이언트가 DNS 해석 — 호스트가 의미하는 IP와 다른 IP를 받음
5. 그 다른 IP로 연결

(2)와 (4) 사이에 URL 문자열의 의미가 변함. ssrf-guard는 두 가지 방식으로 해결:

- **DNS 시점에 화이트리스트를 다시 체크** (`SafeDnsResolver.resolve()`) — resolver가 보는 호스트가 인터셉터가 통과시킨 호스트와 동일해야 함
- **반환된 `InetAddress[]`가 HttpClient의 `Socket.connect()`에 직접 전달** — 해석과 연결 사이에 DNS 재조회 없음. resolver가 검증한 IP가 소켓이 여는 IP

이게 프로젝트 description의 "TOCTOU mitigation" 라인.

## `block-private-networks`가 차단하는 것

기본 `true`. 다음 중 하나에 매치되는 해석:

- **Loopback**: `127.0.0.0/8`, `::1`
- **RFC 1918**: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- **Link-local**: `169.254.0.0/16` (`169.254.169.254` AWS 메타데이터 포함), `fe80::/10`
- **CGNAT**: `100.64.0.0/10`
- **Benchmark**: `198.18.0.0/15`
- **Multicast**: `224.0.0.0/4`, `ff00::/8`
- **IPv6 ULA**: `fc00::/7`
- **Any-local**: `0.0.0.0`, `::`
- **Reserved**: `240.0.0.0/4` (브로드캐스트 주소 `255.255.255.255` 포함)
- **IETF 프로토콜 할당**: `192.0.0.0/24`

IPv4-mapped, IPv4-compatible, IPv4-translated 대역 `::ffff:0:0:0/96`
(`::ffff:0:a.b.c.d` 표기), 6to4와 표준 NAT64 대역 `64:ff9b::/96`에
포함된 IPv4 주소에도 같은 검사를 적용합니다. Teredo에서는 서버와 복원한
클라이언트 주소가 모두 IPv4 검사를 통과해야 합니다.

사설망 차단 정책에서는 로컬 변환용 `64:ff9b:1::/48` 전체를 거부합니다.
[RFC 8215 §5](https://www.rfc-editor.org/rfc/rfc8215.html#section-5)에 따라
이 대역에서는 여러 변환 방식을 사용할 수 있어 마지막 32비트로 IPv4 목적지를
판단할 수 없습니다. 이 보수적인 정책 때문에 로컬 변환기를 통해 공개 서비스로
향하는 정상 요청도 차단될 수 있습니다.

JDK 래퍼는 DNS 응답 중 하나라도 차단 대상이면 요청을 거부합니다. Apache
HttpClient, OkHttp와 Reactor의 다중 주소 조회는 허용된 후보만 남기고 결과가
비면 거부합니다. Feign 인터셉터는 JDK 래퍼와 같은 사전 조회를 합니다. URL
정책만 적용하면 DNS 조회를 하지 않습니다.

OkHttp는 호스트가 이미 IP 리터럴이면 `Dns`를 호출하지 않습니다. 그래서
`SsrfGuardOkHttp.harden(...)`은 각 연결이 실제로 접속하려는 주소에 같은 대역
검사를 적용하는 소켓 팩토리도 함께 설치합니다.

Java 내장 `InetAddress.isSiteLocalAddress()`는 CGNAT, benchmark range, IPv6 카테고리 대부분을 놓치므로 `NetUtil.isPrivateOrLocal()`을 직접 작성해서 모두 커버.

## ssrf-guard가 **하지 않는** 것

솔직한 한계 목록. 경계 인식이 threat model의 일부.

- **HTTP 클라이언트마다 다른 URL 파싱을 검증하지 않음.** JDK `URI` 생성자, Spring `UriComponentsBuilder`, Apache HttpClient의 request line — `://user:pass@a.com\@b.com/` 같은 문자열이 어떤 호스트인지 항상 동의하지 않음. 신뢰할 수 없는 입력에서 URL을 받으면 `RestClient`에 넘기기 전 정규화해야. OWASP cheat sheet의 [URL parser confusion section](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#network-layer) 권장.
- **wrap되지 않은 HTTP 클라이언트는 보호 안 함.** 자동 구성된 `RestClient.Builder` / `RestTemplateBuilder` / `WebClient.Builder` / `OkHttpClient.Builder` 등의 경로를 거치지 않고 직접 만든 `HttpURLConnection` 같은 코드는 SSRF 정책 우회. v3.1+는 주요 Java HTTP 스택 (RestClient · RestTemplate · WebClient · Feign · OkHttp · JDK `HttpClient` · Apache HttpClient 5)과 LLM 툴 dispatch (Spring AI · LangChain4j)를 모두 커버 — 사용 중인 각각에 맞는 모듈을 골라 추가.
- **`java.net.URI`가 읽을 수 있는 호스트만 판단함.** 정책은 `URI.getHost()`에서 호스트를 얻는데, 밑줄이 들어간 이름(`my_service.internal`)과 변환하지 않은 비ASCII 이름(`café.example.com`)에서는 이 값이 비어 있음. 이런 요청은 허용 목록과 무관하게 "호스트 없음"으로 차단됨. 국제화 도메인은 요청 URL에 punycode(`xn--caf-dma.example.com`)로 써야 하고, 허용 목록 항목은 두 표기 모두 가능. 밑줄이 들어간 호스트 이름은 지원하지 않음. 63자를 넘는 DNS 라벨은 일반 `blocked_host`로 차단됨.
- **OkHttp는 `SsrfGuardOkHttp.harden(...)`으로 만든 클라이언트만 완전히 보호됨.** OkHttp는 애플리케이션 인터셉터 아래에서 리다이렉트를 따라가고, IP 리터럴 호스트에는 `Dns`를 호출하지 않음. `SsrfGuardOkHttpInterceptor`만 추가하고 리다이렉트를 스스로 따라가는 클라이언트는 아무 검사도 받기 전에 리다이렉트 홉을 요청함. 인터셉터는 응답이 돌아온 뒤 `blocked_redirect`로 호출을 실패시키고 경고를 한 번 남기지만, 그 홉으로 가는 요청은 이미 전송된 뒤임. `harden`은 OkHttp 자체의 추적을 끄고, 연결 전에 홉마다 검증하고, 연결 시점 주소 검사를 추가함. 연결 시점 검사는 실제로 접속하는 주소를 판단함. HTTP 프록시를 쓰면 그 주소는 프록시이고, SOCKS 프록시 연결은 이 검사를 거치지 않음.
- **Feign은 URL 검사와 사전 DNS 검사만 받고 연결 단계 방어는 없음.** 인터셉터는 Feign이 실제로 보낼 URL을 검증하고, `block-private-networks`가 켜져 있으면 호스트를 먼저 조회해 사설 주소 응답을 거부함. 하지만 전송 계층이 아님. 하위 Feign 클라이언트가 연결할 때 다시 조회하고(고정되지 않으므로 그 사이에 응답이 바뀌는 이름은 못 잡음), JVM에서 조회되지 않는 이름(로드밸런싱 서비스 id)은 검사하지 않으며, **하위 클라이언트가 따라가는 리다이렉트는 재검증하지 않음**. 해당 클라이언트의 리다이렉트 추적을 끄거나(`spring.cloud.openfeign.client.config.default.follow-redirects=false`), 맞는 모듈로 하드닝한 OkHttp 또는 Apache HttpClient 5 클라이언트를 Feign 뒤에 둘 것.
- **JDK 래퍼의 DNS 검사도 사전 조회임.** `SsrfGuardedHttpClient`는 리다이렉트 홉을 직접 재검증하지만, `java.net.http.HttpClient`에는 resolver 훅이 없어서 실제 연결 주소는 한 번 더 조회됨.
- **LLM 어댑터는 툴 빈을 감싸는 것이지 모든 툴 등록 방식을 감싸는 것이 아님.** Spring AI는 `ToolCallback` 빈만 해당하고 `ToolCallbackProvider` 빈, `ChatClient.tools(obj)`, 인라인 콜백은 해당하지 않음. LangChain4j는 `ToolExecutor` 빈만 해당하고 `AiServices`에 넘긴 `@Tool` 메서드 빈 클래스는 해당하지 않음. 이런 경우 `SsrfGuardedToolCallbacks.wrap(...)`이나 `SsrfGuardedToolExecutors.wrap(...)`으로 직접 감쌀 것.
- **WebClient는 v3.1부터 URL 단계 *+* DNS 단계 방어 모두.** v3.0.x WebClient 모듈은 URL 단계 필터만 실행 — 화이트리스트를 통과한 호스트가 사설 IP로 resolve되어도 reactor-netty가 그대로 연결. v3.1의 `SsrfGuardReactorAddressResolverGroup`이 reactor-netty의 address resolver에 후킹해서 다른 모듈과 동일한 사설/loopback 범위로 필터링. 비-Netty WebFlux 백엔드 (Jetty Reactive, Helidon)도 URL 단계 방어는 받음; connector 교체는 reactor-netty classpath 의존.
- **JVM 캐시가 작용할 때 DNS rebinding을 막지 않음.** Java가 DNS 해석을 캐시; JVM이 영구 캐싱 (Java 8u192 이전 보안 정책 default)이면 hostname의 record 변경 후에도 캐시된 IP를 계속 hit. 모던 JVM은 default가 30초이긴 함 — `networkaddress.cache.ttl` 합리적 값 유지.
- **`exact-hosts`에 사설 IP literal을 직접 넣는 걸 막지 않음.** `10.0.0.5`를 화이트리스트하면 인터셉터가 호스트를 통과시키고, DNS resolver가 그 IP로 단락. (단, `block-private-networks=false`로 안 두면) 사설 IP 필터가 여전히 적용되어 요청은 거부 — 하지만 레이어링이 "인터셉터 통과, resolver 거부"이지 "인터셉터 즉시 거부" 아님.
- **응답 본문 검증 안 함.** 화이트리스트 호스트라도 downstream 이슈를 트리거하는 콘텐츠 반환 가능. SSRF 방어는 신뢰하는 호스트로 소켓이 연결될 때 끝남; 그 호스트가 반환하는 건 애플리케이션 로직 책임.

## Threat-model 체크리스트

ssrf-guard 사용 시 추가로 신경 쓸 것:

1. **`block-private-networks=true`로 운영** — 특정 이유로 내부 호출 허용해야 하는 게 아니라면. default가 `true`인 이유가 정확히 이거.
2. **`follow-redirects=true` 유지** — 특정 이유로 리다이렉트 금지해야 하는 게 아니라면. 리다이렉트 비활성은 가끔 defense in depth지만 정상 API 통합을 깨는 경우 많음.
3. **화이트리스트를 보안 중요 설정으로 취급.** 거기 쓸 수 있는 사람은 사실상 ssrf-guard를 우회 가능. 설정 변경은 코드 리뷰 통과.
4. **URL이 user input과 string concat되지 않게.** ssrf-guard가 active여도 `https://api.partner.com/proxy?target=` + user-supplied URL은 자체 SSRF (당신이 공격자의 proxy가 됨). composing 전 user-supplied URL 검증.
5. **로그에서 `SecurityException: Host not allowed` 모니터링.** 공격자 probe이거나 whitelist update가 필요한 정상 통합이거나.

OWASP [SSRF prevention cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)는 6개월에 한 번 re-read 가치 있음.
