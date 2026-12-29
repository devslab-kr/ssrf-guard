package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NetUtil;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import okhttp3.Dns;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * OkHttp {@link Dns} implementation — the DNS-time gate that mirrors what
 * {@code SafeDnsResolver} does for Apache HttpClient 5.
 *
 * <ol>
 *   <li>Refuse to resolve hosts not in the whitelist.</li>
 *   <li>Filter out any resolved IP that's private/loopback/link-local/
 *       metadata. Empty result → {@link UnknownHostException}, which
 *       OkHttp surfaces as a clean connect failure.</li>
 * </ol>
 *
 * <p>Like the HttpClient 5 resolver, this closes the TOCTOU window: OkHttp
 * connects to whatever we return here, so validate=connect consistency is
 * guaranteed.
 *
 * <p><b>OkHttp does not consult {@code Dns} for an IP-literal host.</b> A
 * request or a redirect hop to {@code http://127.0.0.1/} never reaches this
 * class, so it is not a complete private-network filter on its own. Install
 * it through {@link SsrfGuardOkHttp#harden}, which adds
 * {@link SsrfGuardSocketFactory} as the connect-time check that does see
 * literals.
 */
public final class SsrfGuardOkHttpDns implements Dns {

    private static final Logger log = LoggerFactory.getLogger(SsrfGuardOkHttpDns.class);

    private final HostPolicy hostPolicy;
    private final boolean blockPrivate;
    private final SsrfGuardMetrics metrics;
    private final Dns delegate;

    public SsrfGuardOkHttpDns(HostPolicy hostPolicy, boolean blockPrivate, SsrfGuardMetrics metrics) {
        this(hostPolicy, blockPrivate, metrics, null);
    }

    /**
     * @param delegate the resolver that does the lookup (for example a
     *                 DNS-over-HTTPS client already set on the builder), or
     *                 {@code null} for the JDK resolver. Its answers pass
     *                 through the same allowlist and private-address filter.
     */
    public SsrfGuardOkHttpDns(HostPolicy hostPolicy, boolean blockPrivate, SsrfGuardMetrics metrics,
                              Dns delegate) {
        this.hostPolicy = hostPolicy;
        this.blockPrivate = blockPrivate;
        this.metrics = (metrics == null) ? NoOpSsrfGuardMetrics.INSTANCE : metrics;
        this.delegate = delegate;
    }

    public SsrfGuardOkHttpDns(HostPolicy hostPolicy, boolean blockPrivate) {
        this(hostPolicy, blockPrivate, NoOpSsrfGuardMetrics.INSTANCE);
    }

    @NotNull
    @Override
    public List<InetAddress> lookup(@NotNull String hostname) throws UnknownHostException {
        String normalized;
        try {
            normalized = NetUtil.normalizeHost(hostname);
        } catch (IllegalArgumentException e) {
            // Not a valid host name (for example a label over 63 characters).
            metrics.recordBlocked(BlockReason.BLOCKED_HOST, null, hostname);
            log.warn("ssrf-guard: blocked OkHttp DNS — invalid host name (host={})", hostname);
            throw new UnknownHostException("Invalid host name: " + hostname);
        }
        if (!hostPolicy.allows(normalized)) {
            metrics.recordBlocked(BlockReason.BLOCKED_HOST, null, hostname);
            log.warn("ssrf-guard: blocked OkHttp DNS — host not in whitelist (host={})", hostname);
            throw new UnknownHostException("Host not in whitelist: " + normalized);
        }
        List<InetAddress> addrs = delegate == null
                ? Arrays.asList(InetAddress.getAllByName(normalized))
                : delegate.lookup(normalized);
        List<InetAddress> filtered = addrs.stream()
                .filter(a -> !blockPrivate || !NetUtil.isPrivateOrLocal(a))
                .toList();
        if (filtered.isEmpty()) {
            metrics.recordBlocked(BlockReason.BLOCKED_PRIVATE_IP, null, hostname);
            log.warn("ssrf-guard: blocked OkHttp DNS — all resolved IPs are private (host={})", hostname);
            throw new UnknownHostException("No allowed IP after filtering: " + normalized);
        }
        return Collections.unmodifiableList(filtered);
    }
}
