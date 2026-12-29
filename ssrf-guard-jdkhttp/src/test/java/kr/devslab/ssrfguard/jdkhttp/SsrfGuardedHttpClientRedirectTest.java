package kr.devslab.ssrfguard.jdkhttp;

import com.sun.net.httpserver.HttpServer;
import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * The JDK client gives no hook to inspect a redirect hop, so before 3.2.0 a
 * redirect off an allowlisted host was followed with no validation at all.
 * This wrapper now drives the loop itself; these tests run it against a real
 * loopback server, because "does the guard see the hop" is a question about
 * behaviour, not about the shape of the code.
 */
class SsrfGuardedHttpClientRedirectTest {

    private HttpServer server;
    private String base;
    private final HttpClient delegate = HttpClient.newBuilder()
            .proxy(HttpClient.Builder.NO_PROXY)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private final List<String> pathsServed = new CopyOnWriteArrayList<>();
    private final AtomicReference<String> lastMethod = new AtomicReference<>();
    private final AtomicReference<String> lastAuthHeader = new AtomicReference<>();

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(workers);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            pathsServed.add(path);
            lastMethod.set(exchange.getRequestMethod());
            lastAuthHeader.set(exchange.getRequestHeaders().getFirst("Authorization"));

            String location = switch (path) {
                case "/to-metadata" -> "http://169.254.169.254/latest/meta-data/";
                case "/to-other-port" -> base.replace(portOf(base), "9") + "/end";
                case "/to-self" -> "/to-self";
                case "/hop" -> "/end";
                case "/via" -> "/hop";
                case "/bad-location" -> "http://[invalid";
                default -> null;
            };

            if (path.startsWith("/status/")) {
                int status = Integer.parseInt(path.substring("/status/".length()));
                exchange.getResponseHeaders().add("Location", "/end");
                byte[] body = "original".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(status, status == 304 ? -1 : body.length);
                if (status != 304) exchange.getResponseBody().write(body);
            } else if (path.equals("/no-location") || path.equals("/blank-location")) {
                if (path.equals("/blank-location")) exchange.getResponseHeaders().add("Location", "   ");
                exchange.sendResponseHeaders(302, -1);
            } else if (location != null) {
                exchange.getResponseHeaders().add("Location", location);
                exchange.sendResponseHeaders(302, 1);
                exchange.getResponseBody().write(42);
            } else if (path.equals("/see-other")) {
                exchange.getResponseHeaders().add("Location", "/end");
                exchange.sendResponseHeaders(303, -1);
            } else {
                byte[] body = "done".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
            exchange.close();
        });
        server.start();
        base = "http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
        workers.close();
        delegate.close();
    }

    private static String portOf(String url) {
        return url.substring(url.lastIndexOf(':') + 1);
    }

    /** Loopback is the target, so the private-IP rule has to be off to test redirects at all. */
    private UrlPolicy loopbackPolicy() {
        String host = InetAddress.getLoopbackAddress().getHostAddress();
        return new UrlPolicy(
                Set.of("http", "https"),
                Set.of(-1, 80, 443, server.getAddress().getPort()),
                new HostPolicy(List.of(host), List.of()),
                false,  // the target IS an IP literal here
                true,
                NoOpSsrfGuardMetrics.INSTANCE
        );
    }

    private SsrfGuardedHttpClient client(UrlPolicy policy) {
        return new SsrfGuardedHttpClient(delegate, policy, false);
    }

    @Test
    void refuses_a_delegate_that_follows_redirects_itself() {
        // Accepting one would mean the JDK chases Location internally and this
        // wrapper never sees a hop — a guard that silently does nothing.
        try (var following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()) {
            assertThatIllegalArgumentException().isThrownBy(() ->
                    new SsrfGuardedHttpClient(following, loopbackPolicy(), false))
                    .withMessageContaining("Redirect.NEVER");
        }
    }

    @Test
    void follows_an_allowed_redirect_and_returns_the_final_response() throws Exception {
        var response = client(loopbackPolicy()).send(
                HttpRequest.newBuilder(URI.create(base + "/hop")).build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("done");
        assertThat(pathsServed).containsExactly("/hop", "/end");
    }

    @Test
    void blocks_a_redirect_to_cloud_metadata() {
        // The hop the whole library exists for: an allowlisted host answering
        // with a Location that points at the metadata service.
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client(loopbackPolicy()).send(
                        HttpRequest.newBuilder(URI.create(base + "/to-metadata")).build(),
                        HttpResponse.BodyHandlers.ofString()))
                .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT);

        assertThat(pathsServed).containsExactly("/to-metadata");
    }

    @Test
    void blocks_a_redirect_to_a_port_outside_the_policy() {
        // Not caught before 3.2.0: the old hop check looked at the scheme and
        // the host, so a port change on an allowlisted host was followed.
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client(loopbackPolicy()).send(
                        HttpRequest.newBuilder(URI.create(base + "/to-other-port")).build(),
                        HttpResponse.BodyHandlers.ofString()))
                .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT);
    }

    @Test
    void gives_up_after_max_redirects() {
        var client = new SsrfGuardedHttpClient(delegate, loopbackPolicy(), false, 2);

        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> client.send(
                        HttpRequest.newBuilder(URI.create(base + "/to-self")).build(),
                        HttpResponse.BodyHandlers.ofString()))
                .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT)
                .withMessageContaining("Too many redirects");
    }

    @Test
    void downgrades_a_303_to_get_and_drops_the_body() throws Exception {
        var response = client(loopbackPolicy()).send(
                HttpRequest.newBuilder(URI.create(base + "/see-other"))
                        .POST(HttpRequest.BodyPublishers.ofString("payload"))
                        .build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(lastMethod.get()).isEqualTo("GET");
    }

    @Test
    void keeps_credentials_on_a_same_origin_hop() throws Exception {
        client(loopbackPolicy()).send(
                HttpRequest.newBuilder(URI.create(base + "/hop"))
                        .header("Authorization", "Bearer sekrit")
                        .build(),
                HttpResponse.BodyHandlers.ofString());

        // Same scheme, host and port — nothing to protect against here, and
        // stripping would break ordinary authenticated redirects.
        assertThat(lastAuthHeader.get()).isEqualTo("Bearer sekrit");
    }

    private <T> HttpResponse<T> send(boolean async, SsrfGuardedHttpClient client, String path,
                                     HttpResponse.BodyHandler<T> handler) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(base + path)).build();
        if (!async) return client.send(request, handler);
        try {
            return client.sendAsync(request, handler).get(10, TimeUnit.SECONDS);
        } catch (ExecutionException failure) {
            if (failure.getCause() instanceof SsrfGuardException blocked) throw blocked;
            throw failure;
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void only_fetch_redirect_statuses_are_followed(boolean async) throws Exception {
        var client = client(loopbackPolicy());
        for (int status : new int[]{300, 304, 305, 306, 399}) {
            String path = "/status/" + status;
            var response = send(async, client, path, HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(status);
            assertThat(response.body()).isEqualTo(status == 304 ? "" : "original");
            assertThat(pathsServed).containsExactly(path);
            pathsServed.clear();
        }
        for (int status : new int[]{301, 302, 303, 307, 308}) {
            String path = "/status/" + status;
            var response = send(async, client, path, HttpResponse.BodyHandlers.ofString());
            assertThat(response.body()).isEqualTo("done");
            assertThat(pathsServed).containsExactly(path, "/end");
            pathsServed.clear();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void only_the_final_response_reaches_a_streaming_handler(boolean async) throws Exception {
        var statuses = new CopyOnWriteArrayList<Integer>();
        var streams = new CopyOnWriteArrayList<InputStream>();
        HttpResponse.BodyHandler<InputStream> handler = info -> {
            statuses.add(info.statusCode());
            return HttpResponse.BodySubscribers.mapping(HttpResponse.BodySubscribers.ofInputStream(), stream -> {
                streams.add(stream);
                return stream;
            });
        };
        try {
            var response = send(async, client(loopbackPolicy()), "/via", handler);
            assertThat(new String(response.body().readAllBytes(), StandardCharsets.UTF_8)).isEqualTo("done");
            assertThat(statuses).containsExactly(200);
            assertThat(pathsServed).containsExactly("/via", "/hop", "/end");
        } finally {
            for (var stream : streams) stream.close();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void does_not_wait_for_an_unfinished_redirect_body(boolean async) throws Exception {
        var release = new CountDownLatch(1);
        server.createContext("/unfinished", exchange -> {
            try (exchange) {
                exchange.getResponseHeaders().add("Location", "/end");
                exchange.sendResponseHeaders(302, 0);
                exchange.getResponseBody().flush();
                release.await(15, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        });
        try {
            var result = workers.submit(() -> send(async, client(loopbackPolicy()),
                    "/unfinished", HttpResponse.BodyHandlers.ofString()));
            assertThat(result.get(10, TimeUnit.SECONDS).body()).isEqualTo("done");
        } finally {
            release.countDown();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void rejected_hops_never_run_the_callers_handler(boolean async) {
        var statuses = new CopyOnWriteArrayList<Integer>();
        var client = client(loopbackPolicy());
        for (String path : List.of("/bad-location", "/to-other-port")) {
            assertThatExceptionOfType(SsrfGuardException.class)
                    .isThrownBy(() -> send(async, client, path, info -> {
                        statuses.add(info.statusCode());
                        return HttpResponse.BodySubscribers.discarding();
                    }))
                    .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT);
        }
        assertThat(statuses).isEmpty();
        assertThat(pathsServed).containsExactly("/bad-location", "/to-other-port");
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void maxRedirects_zero_blocks_a_redirect_but_returns_a_response_without_location(boolean async)
            throws Exception {
        var client = new SsrfGuardedHttpClient(delegate, loopbackPolicy(), false, 0);
        var statuses = new CopyOnWriteArrayList<Integer>();
        HttpResponse.BodyHandler<Void> handler = info -> {
            statuses.add(info.statusCode());
            return HttpResponse.BodySubscribers.discarding();
        };

        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> send(async, client, "/hop", handler))
                .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT)
                .withMessageContaining("Too many redirects");
        assertThat(statuses).isEmpty();
        for (String path : List.of("/no-location", "/blank-location")) {
            assertThat(send(async, client, path, handler).statusCode()).isEqualTo(302);
        }
        assertThat(statuses).containsExactly(302, 302);
        assertThat(pathsServed).containsExactly("/hop", "/no-location", "/blank-location");
    }
}
