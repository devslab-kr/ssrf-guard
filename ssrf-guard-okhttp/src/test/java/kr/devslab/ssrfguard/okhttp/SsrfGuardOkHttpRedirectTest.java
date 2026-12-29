package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.SocketFactory;
import java.io.IOException;
import java.net.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.ALLOWED;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.EVIL;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.LOOPBACK_DNS;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.ok;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.policy;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.redirect;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.url;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * The hardened setup against real loopback servers. Every assertion about a
 * refused hop also checks the request count, because for SSRF a hop that was
 * refused after the connection was made has already done the damage.
 */
class SsrfGuardOkHttpRedirectTest {

    /** Receives redirect targets; a second origin (same host, different port). */
    private MockWebServer target;
    /** Receives the first request and answers with redirects. */
    private MockWebServer front;

    @BeforeEach
    void start() throws IOException {
        target = OkHttpTestSupport.startServer(Map.of(
                "/secret", ok("internal"),
                "/end", ok("done")));
        Map<String, MockResponse> routes = new HashMap<>();
        routes.put("/end", ok("done"));
        routes.put("/hop", redirect(302, "/end"));
        routes.put("/a", redirect(302, "/b"));
        routes.put("/b", redirect(307, "/hop"));
        routes.put("/loop", redirect(302, "/loop"));
        routes.put("/see-other", redirect(303, "/end"));
        routes.put("/temporary", redirect(307, "/end"));
        routes.put("/no-location", new MockResponse().setResponseCode(302));
        routes.put("/to-literal", redirect(302, url("127.0.0.1", target, "/secret")));
        routes.put("/to-metadata", redirect(302, "http://169.254.169.254/latest/meta-data/"));
        routes.put("/to-evil", redirect(302, url(EVIL, target, "/secret")));
        routes.put("/to-other-origin", redirect(302, url(ALLOWED, target, "/end")));
        routes.put("/chain-to-evil", redirect(302, "/chain-2"));
        routes.put("/chain-2", redirect(302, url(EVIL, target, "/secret")));
        routes.put("/to-ftp", redirect(302, "ftp://" + ALLOWED + "/file"));
        routes.put("/to-userinfo", redirect(302, "http://user:pass@" + ALLOWED + ":" + target.getPort() + "/end"));
        front = OkHttpTestSupport.startServer(routes);
    }

    @AfterEach
    void stop() throws IOException {
        front.shutdown();
        target.shutdown();
    }

    private UrlPolicy allowlistPolicy() {
        return policy(List.of(ALLOWED), true, front, target);
    }

    /** Loopback is the target, so the private-address rule is off unless a test is about it. */
    private OkHttpClient hardened(UrlPolicy policy) {
        return SsrfGuardOkHttp.harden(baseBuilder(), policy, false).build();
    }

    private static OkHttpClient.Builder baseBuilder() {
        return new OkHttpClient.Builder().proxy(Proxy.NO_PROXY).dns(LOOPBACK_DNS);
    }

    private Request get(String path) {
        return new Request.Builder().url(url(ALLOWED, front, path)).build();
    }

    private void assertBlockedRedirect(String path, String messagePart) {
        OkHttpClient client = hardened(allowlistPolicy());
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client.newCall(get(path)).execute())
                .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT)
                .withMessageContaining(messagePart);
    }

    @Test
    void redirect_to_an_ip_literal_is_refused_before_any_connection_to_it() {
        assertBlockedRedirect("/to-literal", "IP-literal");
        assertThat(front.getRequestCount()).isEqualTo(1);
        assertThat(target.getRequestCount()).as("the internal hop must never be requested").isZero();
    }

    @Test
    void redirect_to_the_metadata_address_is_refused() {
        assertBlockedRedirect("/to-metadata", "IP-literal");
        assertThat(front.getRequestCount()).isEqualTo(1);
    }

    @Test
    void redirect_to_a_host_outside_the_allowlist_is_refused_before_any_connection_to_it() {
        // LOOPBACK_DNS would resolve the name, so only the policy stands in the way.
        assertBlockedRedirect("/to-evil", "Host not allowed");
        assertThat(target.getRequestCount()).isZero();
    }

    @Test
    void redirect_carrying_userinfo_or_a_non_http_scheme_is_refused() {
        assertBlockedRedirect("/to-userinfo", "userinfo");
        assertBlockedRedirect("/to-ftp", "not a followable");
        assertThat(target.getRequestCount()).isZero();
    }

    @Test
    void redirect_to_an_allowlisted_host_is_followed() throws IOException {
        OkHttpClient client = hardened(allowlistPolicy());
        try (Response response = client.newCall(get("/hop")).execute()) {
            assertThat(response.code()).isEqualTo(200);
            assertThat(response.body().string()).isEqualTo("done");
            assertThat(response.request().url().encodedPath()).isEqualTo("/end");
        }
        assertThat(front.getRequestCount()).isEqualTo(2);
    }

    @Test
    void chained_redirects_are_each_validated_and_followed() throws IOException {
        OkHttpClient client = hardened(allowlistPolicy());
        try (Response response = client.newCall(get("/a")).execute()) {
            assertThat(response.code()).isEqualTo(200);
        }
        assertThat(front.getRequestCount()).as("/a, /b, /hop, /end").isEqualTo(4);
    }

    @Test
    void a_chain_is_cut_at_the_first_hop_that_breaks_the_policy() {
        assertBlockedRedirect("/chain-to-evil", "Host not allowed");
        assertThat(front.getRequestCount()).as("/chain-to-evil and /chain-2").isEqualTo(2);
        assertThat(target.getRequestCount()).isZero();
    }

    @Test
    void a_redirect_loop_stops_at_the_hop_limit() {
        assertBlockedRedirect("/loop", "Too many redirects: 5");
        assertThat(front.getRequestCount()).isEqualTo(SsrfGuardOkHttpInterceptor.DEFAULT_MAX_REDIRECTS + 1);
    }

    @Test
    void zero_max_redirects_turns_a_redirect_into_a_failure() {
        OkHttpClient client = SsrfGuardOkHttp.harden(baseBuilder(), allowlistPolicy(), false, true, 0).build();
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client.newCall(get("/hop")).execute())
                .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT);
        assertThat(front.getRequestCount()).isEqualTo(1);
    }

    @Test
    void follow_redirects_off_hands_the_3xx_back_untouched() throws IOException {
        OkHttpClient client = SsrfGuardOkHttp.harden(baseBuilder(), allowlistPolicy(), false, false, 5).build();
        try (Response response = client.newCall(get("/to-literal")).execute()) {
            assertThat(response.code()).isEqualTo(302);
        }
        assertThat(front.getRequestCount()).isEqualTo(1);
        assertThat(target.getRequestCount()).isZero();
    }

    @Test
    void a_3xx_without_a_location_is_returned_as_is() throws IOException {
        OkHttpClient client = hardened(allowlistPolicy());
        try (Response response = client.newCall(get("/no-location")).execute()) {
            assertThat(response.code()).isEqualTo(302);
        }
    }

    @Test
    void credential_headers_are_dropped_when_a_hop_crosses_an_origin() throws Exception {
        OkHttpClient client = hardened(allowlistPolicy());
        Request request = get("/to-other-origin").newBuilder()
                .header("Authorization", "Bearer secret")
                .header("Proxy-Authorization", "Basic abc")
                .header("Cookie", "session=1")
                .header("X-Trace", "kept")
                .build();
        try (Response response = client.newCall(request).execute()) {
            assertThat(response.code()).isEqualTo(200);
        }
        RecordedRequest first = front.takeRequest();
        assertThat(first.getHeader("Authorization")).isEqualTo("Bearer secret");
        RecordedRequest hop = target.takeRequest();
        assertThat(hop.getHeader("Authorization")).isNull();
        assertThat(hop.getHeader("Proxy-Authorization")).isNull();
        assertThat(hop.getHeader("Cookie")).isNull();
        assertThat(hop.getHeader("X-Trace")).isEqualTo("kept");
    }

    @Test
    void credential_headers_survive_a_same_origin_hop() throws Exception {
        OkHttpClient client = hardened(allowlistPolicy());
        Request request = get("/hop").newBuilder().header("Authorization", "Bearer secret").build();
        try (Response response = client.newCall(request).execute()) {
            assertThat(response.code()).isEqualTo(200);
        }
        front.takeRequest();
        assertThat(front.takeRequest().getHeader("Authorization")).isEqualTo("Bearer secret");
    }

    @Test
    void a_303_turns_post_into_get_and_drops_the_body() throws Exception {
        OkHttpClient client = hardened(allowlistPolicy());
        Request request = get("/see-other").newBuilder()
                .post(RequestBody.create("payload", MediaType.get("text/plain")))
                .build();
        try (Response response = client.newCall(request).execute()) {
            assertThat(response.code()).isEqualTo(200);
        }
        assertThat(front.takeRequest().getMethod()).isEqualTo("POST");
        RecordedRequest hop = front.takeRequest();
        assertThat(hop.getMethod()).isEqualTo("GET");
        assertThat(hop.getBodySize()).isZero();
        assertThat(hop.getHeader("Content-Type")).isNull();
    }

    @Test
    void a_307_keeps_the_method_and_replays_the_body() throws Exception {
        OkHttpClient client = hardened(allowlistPolicy());
        Request request = get("/temporary").newBuilder()
                .post(RequestBody.create("payload", MediaType.get("text/plain")))
                .build();
        try (Response response = client.newCall(request).execute()) {
            assertThat(response.code()).isEqualTo(200);
        }
        front.takeRequest();
        RecordedRequest hop = front.takeRequest();
        assertThat(hop.getMethod()).isEqualTo("POST");
        assertThat(hop.getBody().readUtf8()).isEqualTo("payload");
    }

    @Test
    void the_first_request_is_still_validated() {
        OkHttpClient client = hardened(allowlistPolicy());
        Request request = new Request.Builder().url(url(EVIL, front, "/end")).build();
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client.newCall(request).execute())
                .matches(e -> e.reason() == BlockReason.BLOCKED_HOST);
        assertThat(front.getRequestCount()).isZero();
    }

    // --- connect-time guard ------------------------------------------------

    @Test
    void an_ip_literal_the_policy_allows_is_still_refused_at_connect_time_when_private() {
        // reject-ip-literal-hosts off and the literal allowlisted: the URL
        // policy passes, and OkHttp never asks Dns about a literal. The
        // socket factory is the only layer left.
        UrlPolicy policy = policy(List.of("127.0.0.1"), false, front);
        OkHttpClient client = SsrfGuardOkHttp.harden(baseBuilder(), policy).build();
        Request request = new Request.Builder().url(url("127.0.0.1", front, "/end")).build();

        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client.newCall(request).execute())
                .matches(e -> e.reason() == BlockReason.BLOCKED_PRIVATE_IP)
                .withMessageContaining("127.0.0.1");
        assertThat(front.getRequestCount()).isZero();
    }

    @Test
    void a_redirect_to_an_allowed_private_ip_literal_is_refused_at_connect_time() {
        UrlPolicy policy = policy(List.of(ALLOWED, "127.0.0.1"), false, front, target);
        // The Dns guard is replaced after hardening, as a resolver that has
        // been rebound to an internal address would behave: the name passes,
        // the literal hop is never resolved at all.
        OkHttpClient client = SsrfGuardOkHttp.harden(baseBuilder(), policy)
                .dns(host -> List.of(java.net.InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1})))
                .socketFactory(new LoopbackOnlyFor(front.getPort()))
                .build();

        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client.newCall(get("/to-literal")).execute())
                .matches(e -> e.reason() == BlockReason.BLOCKED_PRIVATE_IP);
        assertThat(front.getRequestCount()).isEqualTo(1);
        assertThat(target.getRequestCount()).isZero();
    }

    /** The guard for every port but one, so the first request can reach the loopback test server. */
    private static final class LoopbackOnlyFor extends SocketFactory {
        private final SsrfGuardSocketFactory guarded = new SsrfGuardSocketFactory(true);
        private final int openPort;

        LoopbackOnlyFor(int openPort) {
            this.openPort = openPort;
        }

        @Override
        public java.net.Socket createSocket() {
            java.net.Socket guardedSocket = guarded.createSocket();
            return new java.net.Socket() {
                @Override
                public void connect(java.net.SocketAddress endpoint, int timeout) throws IOException {
                    if (((java.net.InetSocketAddress) endpoint).getPort() == openPort) {
                        super.connect(endpoint, timeout);
                    } else {
                        guardedSocket.connect(endpoint, timeout);
                    }
                }
            };
        }

        @Override
        public java.net.Socket createSocket(String host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public java.net.Socket createSocket(String host, int port, java.net.InetAddress l, int lp) {
            throw new UnsupportedOperationException();
        }

        @Override
        public java.net.Socket createSocket(java.net.InetAddress host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public java.net.Socket createSocket(java.net.InetAddress a, int port, java.net.InetAddress l, int lp) {
            throw new UnsupportedOperationException();
        }
    }

    // --- harden() ----------------------------------------------------------

    @Test
    void harden_turns_off_okhttp_redirect_following_and_installs_every_layer() {
        OkHttpClient client = SsrfGuardOkHttp.harden(new OkHttpClient.Builder(), allowlistPolicy()).build();
        assertThat(client.followRedirects()).isFalse();
        assertThat(client.followSslRedirects()).isFalse();
        assertThat(client.dns()).isInstanceOf(SsrfGuardOkHttpDns.class);
        assertThat(client.socketFactory()).isInstanceOf(SsrfGuardSocketFactory.class);
        assertThat(client.interceptors()).hasSize(1).first().isInstanceOf(SsrfGuardOkHttpInterceptor.class);
        assertThat(((SsrfGuardOkHttpInterceptor) client.interceptors().get(0)).followRedirects()).isTrue();
    }

    @Test
    void harden_replaces_a_previously_added_interceptor_instead_of_stacking() {
        UrlPolicy policy = allowlistPolicy();
        OkHttpClient.Builder builder = new OkHttpClient.Builder()
                .addInterceptor(new SsrfGuardOkHttpInterceptor(policy));
        SsrfGuardOkHttp.harden(builder, policy);
        SsrfGuardOkHttp.harden(builder, policy);
        assertThat(builder.build().interceptors()).hasSize(1);
    }

    @Test
    void harden_refuses_a_builder_that_already_has_a_custom_socket_factory() {
        OkHttpClient.Builder builder = new OkHttpClient.Builder().socketFactory(new LoopbackOnlyFor(1));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> SsrfGuardOkHttp.harden(builder, allowlistPolicy()))
                .withMessageContaining("SocketFactory");
        // With the address filters off there is nothing to install, so nothing to refuse.
        SsrfGuardOkHttp.harden(builder, allowlistPolicy(), false);
    }
}
