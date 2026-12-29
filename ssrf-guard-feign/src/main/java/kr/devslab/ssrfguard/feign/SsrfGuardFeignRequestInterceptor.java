package kr.devslab.ssrfguard.feign;

import feign.RequestInterceptor;
import feign.RequestTemplate;
import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.NetUtil;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;

/**
 * Feign {@link RequestInterceptor} that delegates to {@link UrlPolicy} for
 * every outbound Feign call. Runs before the HTTP layer dispatches the
 * request, so policy violations short-circuit by throwing
 * {@code SsrfGuardException} (a {@link SecurityException}).
 *
 * <h2>Which URL is validated</h2>
 * Interceptors run before Feign applies the static target, so the template
 * holds one of two shapes. Normally {@link RequestTemplate#url()} is a path
 * and Feign prepends the target's base URL afterwards. When a method takes a
 * {@link URI} argument the template is already absolute and Feign sends it
 * as is, ignoring the static target. This class makes the same choice Feign
 * does; validating {@code target + template} in the second case judges the
 * static host while the request goes somewhere else.
 *
 * <h2>What this module does not do</h2>
 * It is a request interceptor, not a transport, so two layers the Apache
 * HttpClient 5 based modules have are missing here:
 * <ul>
 *   <li><b>No connection pinning.</b> The optional private-network check
 *       resolves the host before the call and refuses private answers. The
 *       underlying Feign client resolves again when it connects, so a name
 *       whose answer changes in between is not caught. Names that do not
 *       resolve at all (load-balanced service ids) are not checked.</li>
 *   <li><b>No redirect re-validation.</b> If the underlying client follows
 *       redirects, the hops are not seen by this interceptor.</li>
 * </ul>
 */
public final class SsrfGuardFeignRequestInterceptor implements RequestInterceptor {

    private static final Logger log = LoggerFactory.getLogger(SsrfGuardFeignRequestInterceptor.class);

    private final UrlPolicy policy;
    private final boolean blockPrivateNetworks;

    /** URL policy only; no DNS lookup. */
    public SsrfGuardFeignRequestInterceptor(UrlPolicy policy) {
        this(policy, false);
    }

    /**
     * @param blockPrivateNetworks also resolve the request host before the
     *                             call and refuse it when any answer is a
     *                             private or local address. A pre-flight
     *                             check: see the class documentation for
     *                             what it cannot guarantee.
     */
    public SsrfGuardFeignRequestInterceptor(UrlPolicy policy, boolean blockPrivateNetworks) {
        this.policy = policy;
        this.blockPrivateNetworks = blockPrivateNetworks;
    }

    @Override
    public void apply(RequestTemplate template) {
        String url = requestUrl(template);
        URI uri = parse(url);
        if (uri == null) {
            // Something that cannot be read cannot be judged, and skipping
            // it would let the request through unchecked.
            policy.metrics().recordBlocked(BlockReason.BLOCKED_OTHER, null, null);
            log.warn("ssrf-guard: blocked Feign request — URL could not be parsed (reason={})",
                    BlockReason.BLOCKED_OTHER.label());
            throw new SsrfGuardException(BlockReason.BLOCKED_OTHER, null, null,
                    "Feign request URL could not be parsed");
        }
        policy.validate(uri);
        if (blockPrivateNetworks) {
            checkDns(uri);
        }
    }

    public UrlPolicy policy() {
        return policy;
    }

    public boolean blockPrivateNetworks() {
        return blockPrivateNetworks;
    }

    /**
     * The URL Feign will send, decided the way {@code Target.HardCodedTarget}
     * decides it: a template that already starts with {@code http} is used
     * as is, anything else is appended to the target's base URL.
     */
    private static String requestUrl(RequestTemplate template) {
        String url = template.url();
        if (url == null || url.startsWith("http") || template.feignTarget() == null) {
            return url;
        }
        return template.feignTarget().url() + url;
    }

    // The policy judges scheme, userinfo, host and port. When the full URL
    // has a character java.net.URI refuses in the path or query, retry with
    // everything after the authority dropped rather than refusing a request
    // whose target is perfectly readable.
    private static URI parse(String url) {
        if (url == null || url.isEmpty()) return null;
        try {
            return new URI(url);
        } catch (URISyntaxException firstFailure) {
            int schemeEnd = url.indexOf("://");
            if (schemeEnd < 0) return null;
            int authorityEnd = url.length();
            for (int i = schemeEnd + 3; i < url.length(); i++) {
                char c = url.charAt(i);
                if (c == '/' || c == '?' || c == '#') {
                    authorityEnd = i;
                    break;
                }
            }
            try {
                return new URI(url.substring(0, authorityEnd));
            } catch (URISyntaxException ignored) {
                return null;
            }
        }
    }

    private void checkDns(URI uri) {
        String host = uri.getHost();
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(NetUtil.normalizeHost(host));
        } catch (UnknownHostException e) {
            // A load-balanced service id, or a name the client will fail on
            // by itself. There is no address to judge.
            return;
        }
        for (InetAddress address : addresses) {
            if (NetUtil.isPrivateOrLocal(address)) {
                policy.metrics().recordBlocked(BlockReason.BLOCKED_PRIVATE_IP, uri.getScheme(), host);
                log.warn("ssrf-guard: blocked Feign request — host resolves to a private/loopback address "
                        + "(host={}, address={})", host, address.getHostAddress());
                throw new SsrfGuardException(BlockReason.BLOCKED_PRIVATE_IP, uri.getScheme(), host,
                        "DNS resolved to a private/loopback address: " + address.getHostAddress());
            }
        }
    }
}
