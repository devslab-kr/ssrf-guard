package kr.devslab.ssrfguard.webclient;

import com.sun.net.httpserver.HttpServer;
import io.netty.channel.ChannelOption;
import io.netty.handler.timeout.ReadTimeoutException;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.webclient.WebClientCustomizer;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.netty.http.client.HttpClient;
import reactor.test.StepVerifier;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code ssrf.guard.connect-timeout} and {@code ssrf.guard.read-timeout}
 * were documented for every client but the WebClient connector was built
 * with Reactor Netty's defaults: 30 seconds to connect and no response
 * timeout at all.
 */
class SsrfGuardWebClientTimeoutTest {

    private static HttpClient client(SsrfGuardProperties props) {
        return SsrfGuardWebClientAutoConfiguration.ReactorNettyConnectorConfiguration.guardedHttpClient(
                new SsrfGuardReactorAddressResolverGroup(true, NoOpSsrfGuardMetrics.INSTANCE), props);
    }

    @Test
    void default_properties_apply_five_second_connect_and_ten_second_response_timeouts() {
        HttpClient client = client(new SsrfGuardProperties());
        assertThat(client.configuration().options().get(ChannelOption.CONNECT_TIMEOUT_MILLIS)).isEqualTo(5_000);
        assertThat(client.configuration().responseTimeout()).isEqualTo(Duration.ofSeconds(10));
    }

    @Test
    void configured_timeouts_are_applied() {
        SsrfGuardProperties props = new SsrfGuardProperties();
        props.setConnectTimeout(Duration.ofMillis(750));
        props.setReadTimeout(Duration.ofSeconds(3));
        HttpClient client = client(props);
        assertThat(client.configuration().options().get(ChannelOption.CONNECT_TIMEOUT_MILLIS)).isEqualTo(750);
        assertThat(client.configuration().responseTimeout()).isEqualTo(Duration.ofSeconds(3));
    }

    @Test
    void zero_duration_leaves_the_reactor_netty_default() {
        SsrfGuardProperties props = new SsrfGuardProperties();
        props.setConnectTimeout(Duration.ZERO);
        props.setReadTimeout(Duration.ZERO);
        HttpClient client = client(props);
        assertThat(client.configuration().responseTimeout()).isNull();
        assertThat(client.configuration().options().get(ChannelOption.CONNECT_TIMEOUT_MILLIS))
                .isEqualTo(HttpClient.create().configuration().options().get(ChannelOption.CONNECT_TIMEOUT_MILLIS));
    }

    @Test
    void auto_configured_web_client_gives_up_on_a_target_that_never_answers() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/slow", exchange -> {
            try {
                release.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        int port = server.getAddress().getPort();
        try {
            new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(SsrfGuardWebClientAutoConfiguration.class))
                    .withPropertyValues(
                            "ssrf.guard.exact-hosts=localhost",
                            "ssrf.guard.allowed-schemes=http",
                            "ssrf.guard.allowed-ports=" + port,
                            // the target is a loopback test server
                            "ssrf.guard.block-private-networks=false",
                            "ssrf.guard.read-timeout=300ms")
                    .run(ctx -> {
                        WebClient.Builder builder = WebClient.builder();
                        ctx.getBeansOfType(WebClientCustomizer.class).values()
                                .forEach(customizer -> customizer.customize(builder));
                        WebClient webClient = builder.build();

                        StepVerifier.create(webClient.get().uri("http://localhost:" + port + "/slow")
                                        .retrieve().toBodilessEntity())
                                .expectErrorMatches(e -> e.getCause() instanceof ReadTimeoutException)
                                .verify(Duration.ofSeconds(8));
                    });
        } finally {
            release.countDown();
            server.stop(0);
        }
    }
}
