package kr.devslab.ssrfguard.jdkhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.stubbing.Answer;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class SsrfGuardedHttpClientTest {

    private static UrlPolicy policy(List<String> exact) {
        return new UrlPolicy(
                Set.of("http", "https"),
                Set.of(-1, 80, 443),
                new HostPolicy(exact, List.of()),
                true,
                true,
                NoOpSsrfGuardMetrics.INSTANCE
        );
    }

    @Test
    void rejects_compatible_ipv6_before_sync_or_async_dispatch() {
        String host = "::a00:5";
        var allowed = new UrlPolicy(Set.of("https"), Set.of(-1, 443),
                new HostPolicy(List.of(host), List.of()), false, true, NoOpSsrfGuardMetrics.INSTANCE);
        var delegate = mock(HttpClient.class);
        when(delegate.followRedirects()).thenReturn(HttpClient.Redirect.NEVER);
        var safe = new SsrfGuardedHttpClient(delegate, allowed);
        clearInvocations(delegate);
        var req = HttpRequest.newBuilder(URI.create("https://[" + host + "]/")).build();
        allowed.validate(req.uri());
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> safe.send(req, HttpResponse.BodyHandlers.discarding()))
                .matches(e -> e.reason() == BlockReason.BLOCKED_PRIVATE_IP);
        assertThat(safe.sendAsync(req, HttpResponse.BodyHandlers.discarding()))
                .failsWithin(java.time.Duration.ofSeconds(2))
                .withThrowableOfType(ExecutionException.class)
                .withCauseInstanceOf(SsrfGuardException.class);
        verifyNoInteractions(delegate);
    }

    @Test
    void blocks_disallowed_host_before_any_network_io() {
        // delegate is a raw client — we don't expect it to be called.
        SsrfGuardedHttpClient safe = new SsrfGuardedHttpClient(
                HttpClient.newHttpClient(),
                policy(List.of("api.example.com")));

        HttpRequest req = HttpRequest.newBuilder(URI.create("https://evil.com/")).build();
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> safe.send(req, HttpResponse.BodyHandlers.ofString()))
                .matches(e -> e.reason() == BlockReason.BLOCKED_HOST);
    }

    @Test
    void blocks_obfuscated_ip_literal() {
        SsrfGuardedHttpClient safe = new SsrfGuardedHttpClient(
                HttpClient.newHttpClient(),
                policy(List.of("api.example.com")));
        HttpRequest req = HttpRequest.newBuilder(URI.create("http://2130706433/")).build();
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> safe.send(req, HttpResponse.BodyHandlers.ofString()))
                .matches(e -> e.reason() == BlockReason.BLOCKED_IP_LITERAL);
    }

    @Test
    void send_async_returns_failed_future_on_violation() throws Exception {
        SsrfGuardedHttpClient safe = new SsrfGuardedHttpClient(
                HttpClient.newHttpClient(),
                policy(List.of("api.example.com")));
        HttpRequest req = HttpRequest.newBuilder(URI.create("https://evil.com/")).build();
        var future = safe.sendAsync(req, HttpResponse.BodyHandlers.ofString());
        assertThatExceptionOfType(ExecutionException.class)
                .isThrownBy(future::get)
                .withCauseInstanceOf(SsrfGuardException.class);
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void closes_the_intermediate_body_before_policy_rejects_the_next_hop(boolean async) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("https://api.example.com/")).build();
        var delegate = mock(HttpClient.class);
        when(delegate.followRedirects()).thenReturn(HttpClient.Redirect.NEVER);
        var headers = HttpHeaders.of(Map.of("Location", List.of("https://other.example/")), (n, v) -> true);
        var info = mock(HttpResponse.ResponseInfo.class);
        when(info.statusCode()).thenReturn(302);
        when(info.headers()).thenReturn(headers);
        HttpResponse<?> redirect = mock(HttpResponse.class);
        when(redirect.statusCode()).thenReturn(302);
        when(redirect.headers()).thenReturn(headers);
        var cancelled = new AtomicBoolean();
        var closedAtRejection = new AtomicBoolean();
        var metrics = new SsrfGuardMetrics() {
            @Override public void recordAllowed(String scheme, String host) { }
            @Override public void recordBlocked(BlockReason reason, String scheme, String host) {
                closedAtRejection.set(reason == BlockReason.BLOCKED_HOST && cancelled.get());
            }
        };
        var policy = new UrlPolicy(Set.of("https"), Set.of(-1, 443),
                new HostPolicy(List.of("api.example.com"), List.of()), true, true, metrics);
        var client = new SsrfGuardedHttpClient(delegate, policy, false);
        Answer<Object> deliver = call -> {
            HttpResponse.BodyHandler<Void> handler = call.getArgument(1);
            var subscriber = handler.apply(info);
            subscriber.onSubscribe(trackCancellation(cancelled));
            subscriber.getBody().toCompletableFuture().get(5, TimeUnit.SECONDS);
            assertThat(cancelled).isFalse();
            return async ? CompletableFuture.completedFuture(redirect) : redirect;
        };
        if (async) {
            when(delegate.<Void>sendAsync(eq(request), any())).thenAnswer(deliver);
            assertThatExceptionOfType(ExecutionException.class)
                    .isThrownBy(() -> client.sendAsync(request, HttpResponse.BodyHandlers.discarding())
                            .get(5, TimeUnit.SECONDS)).withCauseInstanceOf(SsrfGuardException.class);
        } else {
            when(delegate.<Void>send(eq(request), any())).thenAnswer(deliver);
            assertThatExceptionOfType(SsrfGuardException.class)
                    .isThrownBy(() -> client.send(request, HttpResponse.BodyHandlers.discarding()))
                    .matches(e -> e.reason() == BlockReason.BLOCKED_REDIRECT);
        }
        assertThat(closedAtRejection).isTrue();
    }

    private static Flow.Subscription trackCancellation(AtomicBoolean cancelled) {
        return new Flow.Subscription() {
            @Override public void request(long n) { }
            @Override public void cancel() { cancelled.set(true); }
        };
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void closes_the_redirect_stream_if_delivery_fails_before_or_after_it_arrives(boolean lateStream)
            throws Exception {
        var request = HttpRequest.newBuilder(URI.create("https://api.example.com/")).build();
        var delegate = mock(HttpClient.class);
        when(delegate.followRedirects()).thenReturn(HttpClient.Redirect.NEVER);
        var info = mock(HttpResponse.ResponseInfo.class);
        when(info.statusCode()).thenReturn(302);
        when(info.headers()).thenReturn(HttpHeaders.of(Map.of("Location", List.of("/next")), (n, v) -> true));
        var subscriberReady = new CompletableFuture<HttpResponse.BodySubscriber<Void>>();
        var delivery = new CompletableFuture<HttpResponse<Void>>();
        var cancelled = new AtomicBoolean();
        when(delegate.<Void>sendAsync(eq(request), any())).thenAnswer(call -> {
            HttpResponse.BodyHandler<Void> handler = call.getArgument(1);
            var subscriber = handler.apply(info);
            subscriber.onSubscribe(trackCancellation(cancelled));
            subscriberReady.complete(subscriber);
            return delivery;
        });

        var client = new SsrfGuardedHttpClient(delegate, policy(List.of("api.example.com")), false);
        var result = client.sendAsync(request, HttpResponse.BodyHandlers.discarding());
        var subscriber = subscriberReady.get(5, TimeUnit.SECONDS);
        if (!lateStream) subscriber.getBody().toCompletableFuture().get(5, TimeUnit.SECONDS);
        boolean closedBeforeDelivery = cancelled.get();
        var failure = new IOException("delivery failed");
        delivery.completeExceptionally(failure);
        assertThatExceptionOfType(ExecutionException.class)
                .isThrownBy(() -> result.get(5, TimeUnit.SECONDS)).withCause(failure);
        if (lateStream) subscriber.getBody().toCompletableFuture().get(5, TimeUnit.SECONDS);
        assertThat(closedBeforeDelivery).as("early cancellation can abort a valid JDK response").isFalse();
        assertThat(cancelled).isTrue();
    }

    @Test
    void delegate_is_exposed() {
        HttpClient real = HttpClient.newHttpClient();
        SsrfGuardedHttpClient safe = new SsrfGuardedHttpClient(real, policy(List.of("api.example.com")));
        assertThat(safe.delegate()).isSameAs(real);
    }
}
