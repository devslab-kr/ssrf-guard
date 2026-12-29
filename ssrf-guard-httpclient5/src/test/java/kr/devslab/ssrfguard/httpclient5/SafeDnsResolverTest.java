package kr.devslab.ssrfguard.httpclient5;

import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.apache.hc.client5.http.RedirectException;
import org.apache.hc.client5.http.protocol.HttpClientContext;
import org.apache.hc.core5.http.message.BasicHttpRequest;
import org.apache.hc.core5.http.message.BasicHttpResponse;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class SafeDnsResolverTest {

    @Test
    void filters_translated_addresses_before_returning_socket_candidates() throws Exception {
        String denied = "64:ff9b::a00:5";
        String allowed = "64:ff9b::808:808";
        var dns = new SafeDnsResolver(List.of(denied, allowed), List.of(), true);
        assertThatExceptionOfType(UnknownHostException.class)
                .isThrownBy(() -> dns.resolve(denied, 443))
                .withMessageContaining("No allowed IP after filtering");
        assertThat(dns.resolve(allowed, 443)).singleElement().satisfies(socket -> {
            assertThat(socket.getAddress()).isEqualTo(InetAddress.getByName(allowed));
            assertThat(socket.getPort()).isEqualTo(443);
        });
    }

    @Test
    void rechecks_local_translation_space_on_an_allowlisted_redirect() {
        String target = "64:ff9b:1:1234::808:808";
        var hosts = new HostPolicy(List.of("start.example", target), List.of());
        var metrics = NoOpSsrfGuardMetrics.INSTANCE;
        var policy = new UrlPolicy(Set.of("https"), Set.of(-1, 443), hosts, false, true, metrics);
        var strategy = new SafeRedirectStrategy(new SafeDnsResolver(hosts, true, metrics),
                policy.allowedSchemes(), metrics, policy);
        var request = new BasicHttpRequest("GET", "https://start.example/");
        var response = new BasicHttpResponse(302);
        response.setHeader("Location", "https://[" + target + "]/");
        assertThatExceptionOfType(RedirectException.class)
                .isThrownBy(() -> strategy.getLocationURI(request, response, HttpClientContext.create()))
                .withMessageContaining("No allowed IP after filtering");
    }

    @Test
    void blocks_host_not_in_whitelist() {
        SafeDnsResolver dns = new SafeDnsResolver(
                new HostPolicy(List.of("api.example.com"), List.of()),
                true,
                NoOpSsrfGuardMetrics.INSTANCE);

        assertThatExceptionOfType(UnknownHostException.class)
                .isThrownBy(() -> dns.resolve("evil.com"))
                .withMessageContaining("Host not in whitelist");
    }

    @Test
    void blocks_localhost_when_block_private_is_on() {
        // localhost is in whitelist, but resolves to a loopback address —
        // the private-IP filter should reject it.
        SafeDnsResolver dns = new SafeDnsResolver(
                new HostPolicy(List.of("localhost"), List.of()),
                true,
                NoOpSsrfGuardMetrics.INSTANCE);
        assertThatExceptionOfType(UnknownHostException.class)
                .isThrownBy(() -> dns.resolve("localhost"))
                .withMessageContaining("No allowed IP after filtering");
    }

    @Test
    void allows_localhost_when_block_private_is_off() throws Exception {
        SafeDnsResolver dns = new SafeDnsResolver(
                new HostPolicy(List.of("localhost"), List.of()),
                false,
                NoOpSsrfGuardMetrics.INSTANCE);
        assertThat(dns.resolve("localhost")).isNotEmpty();
    }

    @Test
    void host_name_with_an_overlong_label_is_an_unknown_host_not_an_illegal_argument() {
        // HttpClient treats UnknownHostException as a failed lookup; an
        // IllegalArgumentException from IDN.toASCII escaped as-is.
        var dns = new SafeDnsResolver(List.of("api.example.com"), List.of("example.com"), true);
        assertThatExceptionOfType(UnknownHostException.class)
                .isThrownBy(() -> dns.resolve("a".repeat(64) + ".example.com"))
                .withMessageContaining("Invalid host name");
    }
}
