# 로드맵

[English](roadmap.md)

무엇이 끝났고, 무엇이 대기 중이며, 무엇을 의도적으로 하지 않기로 했는지.
2026-08-09 신설.

자매: [`@devslab/ssrf-guard-js`](https://github.com/devslab-kr/ssrf-guard-js)가
같은 보안 모델을 JS/TS로, 자기 버전 라인으로 낸다 — 모델을 공유하지 릴리스
라인을 공유하지 않는다.

## 현재 상태

- Maven Central의 `3.3.1`은 Spring Boot 3.5용입니다. [IPv6 주소 분류](guides/security-model.ko.md) 개선을 포함합니다.
- `4.1.0`은 Java 21과 Spring Boot 4.2용입니다. [버전 정책](https://github.com/devslab-kr/.github/blob/main/.github/VERSIONING.md)에 따라 Boot 3과 4의 릴리스를 구분합니다.
- **모듈:** core, llm, HTTP 클라이언트 어댑터 7종(RestTemplate·RestClient·
  WebClient·Feign·OkHttp·JdkHttp·HttpClient5), LLM 어댑터 2종(Spring AI·
  LangChain4j), 벤치마크
- **데모:** [devslab-examples](https://github.com/devslab-kr/devslab-examples)에 8종

## 다음

**4.1.0의 보안 수정을 Spring Boot 3 라인에도 넣을지 결정.**
`3.3.1`에는 들어 있지 않다.

**OkHttp 리다이렉트 홉: 4.1.0에서 수정됨.**

3.3.0이 코어의 단일 정의([`RedirectGuard`](https://github.com/devslab-kr/ssrf-guard/blob/main/ssrf-guard-core/src/main/java/kr/devslab/ssrfguard/core/RedirectGuard.java))로
모든 홉에 첫 요청과 같은 검사를 주었다. 대상은 `jdkhttp`와 `httpclient5`였다.
OkHttp는 빠졌고, 이 페이지는 남은 위험이 좁다고 적어 두었다. 그 설명은 틀렸고
여기서 바로잡는다:

- 이전 글은 `Dns` 계층이 홉마다 호스트 허용 목록과 사설 IP를 재검사하므로
  리다이렉트로는 내부 주소에 닿을 수 없다고 했다. **OkHttp는 IP 리터럴 호스트에
  `Dns`를 호출하지 않는다.** 허용된 호스트에서 `http://169.254.169.254/`나
  `http://127.0.0.1/`로 가는 리다이렉트는 4.0.0까지의 모든 릴리스에서 인터셉터와
  `Dns` 가드 어느 쪽의 검사도 받지 않고 따라갔다. `Dns` 가드를 설치하지 않은
  경우에는 허용 목록 밖 호스트 이름으로 가는 리다이렉트도 따라갔다.
- **network interceptor는 그 이음매가 아니다.** OkHttp는 그걸 **연결이 맺어진
  뒤에** 호출한다. 메타데이터 주소를 상대로 한 시도가
  `SocketException: Network is unreachable`로 실패했다. 소켓이 이미 열렸다는
  뜻이다. SSRF에서는 **연결 자체가 공격**이므로, 그 수정은 리뷰에서 옳아 보였을
  것이고 틀렸을 것이다.
- 수정은 `jdkhttp`가 받은 처리와 같다. `SsrfGuardOkHttp.harden(...)`이 OkHttp
  자신의 리다이렉트 추적을 끄고, 인터셉터가 루프를 직접 돌리며 연결 전에 홉마다
  `RedirectGuard`로 재검증하고, 소켓 팩토리가 연결 시점에 사설 주소를 거부해서
  resolver가 무엇을 보았든 IP 리터럴까지 막는다.
- `SsrfGuardOkHttpInterceptor`만 추가한 클라이언트도 계속 동작하며, 이제 정책을
  어기는 리다이렉트 홉이 있으면 응답이 돌아올 때 호출이 실패한다. 다만 그 시점은
  홉을 이미 요청한 뒤이므로 이런 클라이언트는 `harden`으로 옮겨야 한다.

이후에도 남는 것: Feign에는 연결 단계 이음매가 아예 없고(URL 검사와 사전 DNS
조회뿐이며 리다이렉트는 재검증하지 않음), JDK 래퍼의 DNS 검사는 연결에 고정되지
않는 사전 조회다. 둘 다 [보안 모델](guides/security-model.md)에 적혀 있다.

교차 라이브러리 발견은 자매의
[정합성 감사](https://github.com/devslab-kr/ssrf-guard-js/blob/main/docs/parity.ko.md)에
기록한다.

## 출시 완료

| 버전 | 내용 |
| --- | --- |
| 4.1.0 | **보안:** OkHttp 리다이렉트 홉, Feign URL 검증, 툴 입력 스캐너의 URL 표기, 사설 주소 대역 |
| 4.0.0 | Spring Boot 4 클라이언트 자동 구성, Jackson 3, HTTP 연결 제한 시간 적용 |
| 3.3.1 | IPv6 주소 분류와 JDK HTTP 리디렉션 검사 개선 |
| 3.3.0 | 코어 `RedirectGuard`로 리다이렉트 홉 정합성. 툴 입력 스캐너가 비-`http(s)` 스킴과 프로토콜 상대 URL을 정책 전에 버리지 않게 됨. 파괴적 변경 1건 — `SsrfGuardedHttpClient`가 `Redirect.NEVER` delegate 요구 |
| 3.2.0 | LLM 툴 입력 가드의 `scanEmbedded`. `java.net.URI`가 파싱 못 하는 툴 입력 URL이 검증을 건너뛰지 않게 됨 |
| 3.1.1 | **보안:** LLM 툴 입력 가드의 대문자 스킴 우회 |
| 3.1.0 | LLM 코어 추출, LangChain4j 어댑터, WebClient DNS 갭, GraalVM 힌트 |

전체 노트는 [변경 이력](changelog.ko.md)에.

## 상시 관행

기능이 아니라, 계속 일어나야 하는 것들:

- **여기서 코어 로직이 바뀔 때마다
  [정합성 체크리스트](https://github.com/devslab-kr/ssrf-guard-js/blob/main/docs/parity.ko.md)를
  훑을 것** — 스캐너 수집, IP 분류, 리다이렉트 시맨틱, 차단 사유. 1회차가 양쪽
  모두에서 어긋남을 찾았고, 그중 둘은 이쪽에서 URL이 검증을 통째로 빠져나가게
  두고 있었다. **소스가 아니라 동작을 대조할 것**: 두 구현을 나란히 읽는 건
  애초에 3.1.1 우회가 양쪽에서 동시에 리뷰를 통과한 방식이다.
- **[릴리스 런북](releasing.ko.md)을 따를 것** — 특히, 어떤 버전이 미출시라고
  가정하기 전에 태그와 Maven Central을 확인할 것.

## 하지 않기로 한 것

- **JS 자매의 기능 집합 따라가기.** `maxBytes`·`checkUrl`·정책 헬퍼는 아직 JS
  전용이다. JS 전용 기능이 있는 건 정합성 실패가 아니다. **양쪽에 다 있는데
  다르게 구현된 것**이 실패다.
