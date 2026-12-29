package kr.devslab.ssrfguard.httpclient5;

import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.UrlPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardProperties;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.util.Timeout;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

/**
 * Wires the Apache HttpClient 5 SSRF defenses (DNS resolver + redirect
 * strategy) as Spring beans. Higher-level modules ({@code ssrf-guard-restclient},
 * future {@code ssrf-guard-resttemplate-httpclient}) depend on the
 * {@link CloseableHttpClient} bean here.
 *
 * <p>Gated on:
 * <ul>
 *   <li>{@code CloseableHttpClient.class} on the classpath — the entire
 *       module is opt-in.</li>
 *   <li>{@code ssrf.guard.enabled=true} (default).</li>
 * </ul>
 */
@AutoConfiguration
@ConditionalOnClass(CloseableHttpClient.class)
@EnableConfigurationProperties(SsrfGuardProperties.class)
@ConditionalOnProperty(prefix = "ssrf.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SsrfGuardHttpClient5AutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    HostPolicy ssrfHostPolicy(SsrfGuardProperties props) {
        return new HostPolicy(props.getExactHosts(), props.getSuffixes());
    }

    @Bean
    @ConditionalOnMissingBean
    SafeDnsResolver ssrfSafeDnsResolver(HostPolicy hostPolicy,
                                        SsrfGuardProperties props,
                                        ObjectProvider<SsrfGuardMetrics> metrics) {
        return new SafeDnsResolver(hostPolicy, props.isBlockPrivateNetworks(),
                metrics.getIfAvailable(() -> NoOpSsrfGuardMetrics.INSTANCE));
    }

    @Bean
    @ConditionalOnMissingBean
    UrlPolicy ssrfUrlPolicy(HostPolicy hostPolicy,
                            SsrfGuardProperties props,
                            ObjectProvider<SsrfGuardMetrics> metrics) {
        return new UrlPolicy(
                props.getAllowedSchemes(),
                props.getAllowedPorts(),
                hostPolicy,
                props.isRejectIpLiteralHosts(),
                props.isRejectUserInfo(),
                metrics.getIfAvailable(() -> NoOpSsrfGuardMetrics.INSTANCE)
        );
    }

    @Bean
    @ConditionalOnMissingBean
    CloseableHttpClient ssrfHttpClient(SafeDnsResolver dns,
                                       SsrfGuardProperties props,
                                       ObjectProvider<SsrfGuardMetrics> metrics,
                                       UrlPolicy policy) {
        var builder = HttpClients.custom()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                        .setDnsResolver(dns)
                        .setDefaultConnectionConfig(ConnectionConfig.custom()
                                .setConnectTimeout(Timeout.ofMilliseconds(props.getConnectTimeout().toMillis()))
                                .build())
                        .build())
                .disableAutomaticRetries();

        if (props.isFollowRedirects()) {
            builder.setRedirectStrategy(new SafeRedirectStrategy(
                    dns,
                    props.getAllowedSchemes(),
                    metrics.getIfAvailable(() -> NoOpSsrfGuardMetrics.INSTANCE),
                    policy
            ));
        } else {
            builder.disableRedirectHandling();
        }

        return builder.build();
    }
}
