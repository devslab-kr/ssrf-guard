package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.UrlPolicy;
import okhttp3.Dns;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import java.io.IOException;
import java.net.InetAddress;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Loopback servers reached through test host names. Resolving the names with
 * a fixed {@link Dns} keeps the tests off the machine's own "localhost"
 * mapping, and proves a block came from the policy rather than from a name
 * that happens not to resolve.
 */
final class OkHttpTestSupport {

    static final String ALLOWED = "allowed.test";
    static final String EVIL = "evil.test";

    /** Every name resolves to the loopback server, including the ones the policy refuses. */
    static final Dns LOOPBACK_DNS = host -> List.of(InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1}));

    private OkHttpTestSupport() {
    }

    static MockWebServer startServer(Map<String, MockResponse> routes) throws IOException {
        MockWebServer server = new MockWebServer();
        Map<String, MockResponse> table = new ConcurrentHashMap<>(routes);
        server.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                MockResponse response = table.get(request.getPath());
                return response != null ? response.clone() : new MockResponse().setResponseCode(404);
            }
        });
        server.start(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0);
        return server;
    }

    static MockResponse redirect(int status, String location) {
        return new MockResponse().setResponseCode(status).addHeader("Location", location).setBody("moved");
    }

    static MockResponse ok(String body) {
        return new MockResponse().setResponseCode(200).setBody(body);
    }

    static String url(String host, MockWebServer server, String path) {
        return "http://" + host + ":" + server.getPort() + path;
    }

    static UrlPolicy policy(List<String> exactHosts, boolean rejectIpLiterals, MockWebServer... servers) {
        Set<Integer> ports = new HashSet<>();
        for (MockWebServer s : servers) ports.add(s.getPort());
        return new UrlPolicy(
                Set.of("http", "https"),
                ports,
                new HostPolicy(exactHosts, List.of()),
                rejectIpLiterals,
                true,
                NoOpSsrfGuardMetrics.INSTANCE
        );
    }
}
