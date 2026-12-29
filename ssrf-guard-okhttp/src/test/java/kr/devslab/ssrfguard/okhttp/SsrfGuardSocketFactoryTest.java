package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.util.Map;

import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.ok;
import static kr.devslab.ssrfguard.okhttp.OkHttpTestSupport.url;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class SsrfGuardSocketFactoryTest {

    private MockWebServer server;

    @BeforeEach
    void start() throws IOException {
        server = OkHttpTestSupport.startServer(Map.of("/end", ok("done")));
    }

    @AfterEach
    void stop() throws IOException {
        server.shutdown();
    }

    @Test
    void refuses_to_connect_to_a_loopback_address() throws IOException {
        var factory = new SsrfGuardSocketFactory(true);
        InetAddress loopback = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        try (Socket socket = factory.createSocket()) {
            assertThatExceptionOfType(SsrfGuardConnectBlockedException.class)
                    .isThrownBy(() -> socket.connect(new InetSocketAddress(loopback, server.getPort())))
                    .matches(e -> e.reason() == BlockReason.BLOCKED_PRIVATE_IP)
                    .matches(e -> e.address().equals("127.0.0.1"));
            assertThat(socket.isConnected()).isFalse();
        }
        // The pre-connected variants go through the same check.
        assertThatExceptionOfType(SsrfGuardConnectBlockedException.class)
                .isThrownBy(() -> factory.createSocket("127.0.0.1", server.getPort()));
        assertThatExceptionOfType(SsrfGuardConnectBlockedException.class)
                .isThrownBy(() -> factory.createSocket(loopback, server.getPort()));
        assertThatExceptionOfType(SsrfGuardConnectBlockedException.class)
                .isThrownBy(() -> factory.createSocket(InetAddress.getByName("169.254.169.254"), 80));
    }

    @Test
    void connects_normally_when_the_filter_is_off() throws IOException {
        var factory = new SsrfGuardSocketFactory(false);
        try (Socket socket = factory.createSocket("127.0.0.1", server.getPort())) {
            assertThat(socket.isConnected()).isTrue();
        }
    }

    @Test
    void okhttp_never_asks_dns_about_an_ip_literal_but_the_socket_factory_still_sees_it() {
        // No interceptor here: the block reaches the caller as the
        // IOException OkHttp's connection code expects.
        OkHttpClient client = new OkHttpClient.Builder()
                .proxy(Proxy.NO_PROXY)
                .dns(host -> {
                    throw new AssertionError("Dns must not be consulted for an IP literal: " + host);
                })
                .socketFactory(new SsrfGuardSocketFactory(true))
                .build();
        Request request = new Request.Builder().url(url("127.0.0.1", server, "/end")).build();

        assertThatExceptionOfType(IOException.class)
                .isThrownBy(() -> client.newCall(request).execute().close())
                .matches(e -> e instanceof SsrfGuardConnectBlockedException
                        || e.getCause() instanceof SsrfGuardConnectBlockedException);
        assertThat(server.getRequestCount()).isZero();
    }
}
