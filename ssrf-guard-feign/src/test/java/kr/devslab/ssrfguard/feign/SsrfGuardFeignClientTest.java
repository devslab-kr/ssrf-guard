package kr.devslab.ssrfguard.feign;

import feign.Client;
import feign.Feign;
import feign.RequestLine;
import feign.RequestTemplate;
import feign.Response;
import feign.Target;
import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Drives the interceptor through a real Feign client, because the question
 * is what Feign's {@link RequestTemplate} holds when interceptors run, not
 * what a hand-built template can be made to hold. A method with a
 * {@link URI} argument produces an absolute template that replaces the
 * static target; the interceptor used to validate
 * {@code target + template} anyway.
 */
class SsrfGuardFeignClientTest {

    interface Api {
        @RequestLine("GET /v1/items")
        String items();

        @RequestLine("GET /fetch")
        String fetch(URI host);
    }

    private final List<String> sent = new CopyOnWriteArrayList<>();

    private final Client recording = (request, options) -> {
        sent.add(request.url());
        return Response.builder()
                .status(200)
                .reason("OK")
                .request(request)
                .headers(Map.of())
                .body("ok", StandardCharsets.UTF_8)
                .build();
    };

    private static UrlPolicy policy(List<String> exact, boolean rejectIpLiterals) {
        return new UrlPolicy(
                Set.of("http", "https"),
                Set.of(-1, 80, 443),
                new HostPolicy(exact, List.of()),
                rejectIpLiterals,
                true,
                NoOpSsrfGuardMetrics.INSTANCE
        );
    }

    private Api api(String baseUrl, SsrfGuardFeignRequestInterceptor interceptor) {
        return Feign.builder()
                .client(recording)
                .requestInterceptor(interceptor)
                .target(Api.class, baseUrl);
    }

    private Api api(String baseUrl) {
        return api(baseUrl, new SsrfGuardFeignRequestInterceptor(policy(List.of("api.example.com"), true)));
    }

    @Test
    void relative_template_is_validated_against_the_static_target() {
        assertThat(api("https://api.example.com/api").items()).isEqualTo("ok");
        assertThat(sent).containsExactly("https://api.example.com/api/v1/items");

        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> api("https://evil.example/api").items())
                .matches(e -> e.reason() == BlockReason.BLOCKED_HOST);
        assertThat(sent).hasSize(1);
    }

    @Test
    void uri_argument_to_another_host_is_blocked() {
        // With a path on the static target, "target + template" parsed as
        // https://api.example.com/apihttps://evil.example/fetch: the
        // allowlisted host, while Feign sent the request to evil.example.
        Api api = api("https://api.example.com/api");
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> api.fetch(URI.create("https://evil.example")))
                .matches(e -> e.reason() == BlockReason.BLOCKED_HOST)
                .matches(e -> "evil.example".equals(e.host()));
        assertThat(sent).as("nothing may reach the client").isEmpty();
    }

    @Test
    void uri_argument_to_the_metadata_address_is_blocked() {
        Api api = api("https://api.example.com/api");
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> api.fetch(URI.create("http://169.254.169.254/latest")))
                .matches(e -> e.reason() == BlockReason.BLOCKED_IP_LITERAL);
        assertThat(sent).isEmpty();
    }

    @Test
    void uri_argument_with_an_ipv6_literal_is_blocked_instead_of_skipped() {
        // The concatenated string was not a valid URI, and the parse failure
        // used to return without validating anything.
        Api api = api("https://api.example.com/api");
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> api.fetch(URI.create("http://[::1]")))
                .matches(e -> e.reason() == BlockReason.BLOCKED_IP_LITERAL);
        assertThat(sent).isEmpty();
    }

    @Test
    void uri_argument_to_the_allowlisted_host_is_sent_where_it_points() {
        // Without a path on the static target the concatenation read as host
        // "api.example.comhttps" and a legitimate call was refused.
        Api api = api("https://api.example.com");
        assertThat(api.fetch(URI.create("https://api.example.com/tenant-7"))).isEqualTo("ok");
        assertThat(sent).containsExactly("https://api.example.com/tenant-7/fetch");
    }

    @Test
    void url_that_cannot_be_parsed_is_blocked_not_skipped() {
        var interceptor = new SsrfGuardFeignRequestInterceptor(policy(List.of("api.example.com"), true));
        RequestTemplate template = new RequestTemplate();
        template.feignTarget(new UnparseableTarget());
        template.uri("/v1/items");

        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> interceptor.apply(template))
                .matches(e -> e.reason() == BlockReason.BLOCKED_OTHER);
    }

    /** A target whose base URL has no readable authority. */
    private static final class UnparseableTarget implements Target<Object> {
        @Override
        public Class<Object> type() {
            return Object.class;
        }

        @Override
        public String name() {
            return "unparseable";
        }

        @Override
        public String url() {
            return "https://api.example.com evil.example";
        }

        @Override
        public feign.Request apply(RequestTemplate input) {
            throw new UnsupportedOperationException();
        }
    }

    // --- pre-flight private-network check ---------------------------------

    @Test
    void host_resolving_to_loopback_is_blocked_when_the_private_network_check_is_on() {
        var guarded = new SsrfGuardFeignRequestInterceptor(policy(List.of("localhost"), true), true);
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> api("http://localhost", guarded).items())
                .matches(e -> e.reason() == BlockReason.BLOCKED_PRIVATE_IP);
        assertThat(sent).isEmpty();
    }

    @Test
    void allowlisted_private_ip_literal_is_blocked_when_the_private_network_check_is_on() {
        var guarded = new SsrfGuardFeignRequestInterceptor(policy(List.of("10.0.0.5"), false), true);
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> api("http://10.0.0.5", guarded).items())
                .matches(e -> e.reason() == BlockReason.BLOCKED_PRIVATE_IP);
        assertThat(sent).isEmpty();
    }

    @Test
    void the_single_argument_constructor_does_no_dns_lookup() {
        var urlOnly = new SsrfGuardFeignRequestInterceptor(policy(List.of("localhost"), true));
        assertThat(urlOnly.blockPrivateNetworks()).isFalse();
        assertThat(api("http://localhost", urlOnly).items()).isEqualTo("ok");
    }

    @Test
    void a_name_that_does_not_resolve_is_left_to_the_client() {
        // Load-balanced service ids look like this to the JVM resolver.
        var guarded = new SsrfGuardFeignRequestInterceptor(policy(List.of("inventory.invalid"), true), true);
        assertThat(api("http://inventory.invalid", guarded).items()).isEqualTo("ok");
    }
}
