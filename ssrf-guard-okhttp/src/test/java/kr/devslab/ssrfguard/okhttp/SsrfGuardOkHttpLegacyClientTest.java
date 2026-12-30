package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.Proxy;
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

/**
 * The setup the documentation used to recommend: the interceptor added with
 * {@code addInterceptor} to a client that still follows redirects itself.
 * OkHttp follows below application interceptors and never asks {@code Dns}
 * about an IP-literal host, so nothing checked the hop. These clients must
 * not stay silently exposed: the hops are checked when the response returns.
 */
class SsrfGuardOkHttpLegacyClientTest {

    private MockWebServer server;

    @BeforeEach
    void start() throws IOException {
        server = OkHttpTestSupport.startServer(Map.of(
                "/secret", ok("internal"),
                "/end", ok("done")));
    }

    @AfterEach
    void stop() throws IOException {
        server.shutdown();
    }

    private OkHttpClient autoFollowingClient(UrlPolicy policy) {
        return new OkHttpClient.Builder()
                .proxy(Proxy.NO_PROXY)
                .dns(LOOPBACK_DNS)
                .addInterceptor(new SsrfGuardOkHttpInterceptor(policy))
                .build();
    }

    @Test
    void redirect_to_an_ip_literal_followed_by_okhttp_is_refused_when_the_response_returns() throws IOException {
        MockWebServer front = OkHttpTestSupport.startServer(Map.of(
                "/go", redirect(302, url("127.0.0.1", server, "/secret"))));
        try {
            UrlPolicy policy = policy(List.of(ALLOWED), true, server, front);
            OkHttpClient client = autoFollowingClient(policy);
            Request request = new Request.Builder().url(url(ALLOWED, front, "/go")).build();

            assertThatExceptionOfType(SsrfGuardException.class)
                    .isThrownBy(() -> client.newCall(request).execute())
                    .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT)
                    .withMessageContaining("IP-literal");
        } finally {
            front.shutdown();
        }
    }

    @Test
    void redirect_to_a_host_outside_the_allowlist_is_refused_when_the_response_returns() throws IOException {
        MockWebServer front = OkHttpTestSupport.startServer(Map.of(
                "/go", redirect(302, url(EVIL, server, "/secret"))));
        try {
            // The first server uses a port the policy allows, so the only
            // rule the hop breaks is the host allowlist. Without the Dns
            // guard on the client, nothing below the interceptor stops it.
            UrlPolicy policy = policy(List.of(ALLOWED), true, server, front);
            OkHttpClient client = autoFollowingClient(policy);
            Request request = new Request.Builder().url(url(ALLOWED, front, "/go")).build();

            assertThatExceptionOfType(SsrfGuardException.class)
                    .isThrownBy(() -> client.newCall(request).execute())
                    .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT)
                    .withMessageContaining("Host not allowed");
        } finally {
            front.shutdown();
        }
    }

    @Test
    void redirect_within_the_allowlist_still_works() throws IOException {
        MockWebServer front = OkHttpTestSupport.startServer(Map.of(
                "/go", redirect(302, url(ALLOWED, server, "/end"))));
        try {
            UrlPolicy policy = policy(List.of(ALLOWED), true, server, front);
            OkHttpClient client = autoFollowingClient(policy);
            Request request = new Request.Builder().url(url(ALLOWED, front, "/go")).build();

            try (Response response = client.newCall(request).execute()) {
                assertThat(response.code()).isEqualTo(200);
                assertThat(response.body().string()).isEqualTo("done");
            }
        } finally {
            front.shutdown();
        }
    }

    @Test
    void a_client_with_redirects_turned_off_still_gets_the_3xx_back_untouched() throws IOException {
        MockWebServer front = OkHttpTestSupport.startServer(Map.of(
                "/go", redirect(302, url(ALLOWED, server, "/end"))));
        try {
            UrlPolicy policy = policy(List.of(ALLOWED), true, server, front);
            OkHttpClient client = autoFollowingClient(policy).newBuilder()
                    .followRedirects(false)
                    .build();
            Request request = new Request.Builder().url(url(ALLOWED, front, "/go")).build();

            try (Response response = client.newCall(request).execute()) {
                assertThat(response.code()).isEqualTo(302);
            }
            assertThat(server.getRequestCount()).isZero();
        } finally {
            front.shutdown();
        }
    }
}
