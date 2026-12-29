package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.UrlPolicy;
import okhttp3.Dns;
import okhttp3.OkHttpClient;

import javax.net.SocketFactory;

/**
 * The supported way to put SSRF Guard on an OkHttp client: one call that
 * installs every layer and turns off the one OkHttp feature that would
 * bypass them.
 *
 * <pre>{@code
 * OkHttpClient client = SsrfGuardOkHttp
 *     .harden(new OkHttpClient.Builder(), urlPolicy)
 *     .build();
 * }</pre>
 *
 * <h2>What it configures, and why each part is needed</h2>
 * <ol>
 *   <li>{@code followRedirects(false)} and {@code followSslRedirects(false)}.
 *       OkHttp follows redirects <i>below</i> application interceptors, so an
 *       interceptor sees the first request only. Left on, a redirect off an
 *       allowlisted host is followed with no policy check at all.</li>
 *   <li>{@link SsrfGuardOkHttpInterceptor} with redirect handling: it follows
 *       each 3xx itself and validates the hop against the full
 *       {@link UrlPolicy} before any connection to it is attempted.</li>
 *   <li>{@link SsrfGuardOkHttpDns}: host allowlist and private-address filter
 *       at resolution time. A {@code Dns} already on the builder keeps doing
 *       the lookups; its answers are filtered.</li>
 *   <li>{@link SsrfGuardSocketFactory}: the same private-address rule at
 *       connect time. OkHttp skips {@code Dns} for IP-literal hosts, so this
 *       is what stops {@code http://127.0.0.1/} and
 *       {@code http://169.254.169.254/} when IP literals are allowed by the
 *       policy.</li>
 * </ol>
 *
 * <p>Call it <b>last</b>, after any other interceptor that may rewrite the
 * request URL, and do not re-enable {@code followRedirects} afterwards.
 */
public final class SsrfGuardOkHttp {

    private SsrfGuardOkHttp() {
    }

    /** Private networks blocked, redirects followed and re-validated, at most five hops. */
    public static OkHttpClient.Builder harden(OkHttpClient.Builder builder, UrlPolicy policy) {
        return harden(builder, policy, true);
    }

    /**
     * @param blockPrivateNetworks the {@code ssrf.guard.block-private-networks}
     *                             setting; {@code false} skips the address
     *                             filters and keeps the URL and redirect checks
     */
    public static OkHttpClient.Builder harden(OkHttpClient.Builder builder, UrlPolicy policy,
                                              boolean blockPrivateNetworks) {
        return harden(builder, policy, blockPrivateNetworks, true,
                SsrfGuardOkHttpInterceptor.DEFAULT_MAX_REDIRECTS);
    }

    /**
     * @param followRedirects {@code false} hands a 3xx back to the caller
     *                        untouched, the same as OkHttp's own setting
     * @param maxRedirects    hops allowed when following; {@code 0} turns a
     *                        redirect into a {@code blocked_redirect} failure
     * @throws IllegalArgumentException when private networks are to be blocked
     *         and the builder already carries a custom {@code SocketFactory}.
     *         The connect-time check has to own socket creation, and silently
     *         replacing or skipping the existing factory would both be wrong.
     */
    public static OkHttpClient.Builder harden(OkHttpClient.Builder builder, UrlPolicy policy,
                                              boolean blockPrivateNetworks, boolean followRedirects,
                                              int maxRedirects) {
        if (policy == null) throw new IllegalArgumentException("policy must not be null");
        // The builder has no getters; a throwaway client is how its current
        // Dns and SocketFactory are read.
        OkHttpClient current = builder.build();

        if (blockPrivateNetworks && !(current.socketFactory() instanceof SsrfGuardSocketFactory)) {
            if (current.socketFactory() != SocketFactory.getDefault()) {
                throw new IllegalArgumentException(
                        "SsrfGuardOkHttp.harden installs its own SocketFactory for the connect-time "
                                + "private-address check, but the builder already has "
                                + current.socketFactory().getClass().getName() + ". Remove it, or wire "
                                + "SsrfGuardOkHttpInterceptor and SsrfGuardOkHttpDns by hand and accept "
                                + "that IP-literal targets are then only covered by reject-ip-literal-hosts.");
            }
            builder.socketFactory(new SsrfGuardSocketFactory(true, policy.metrics()));
        }

        if (!(current.dns() instanceof SsrfGuardOkHttpDns)) {
            Dns existing = current.dns() == Dns.SYSTEM ? null : current.dns();
            builder.dns(new SsrfGuardOkHttpDns(policy.hostPolicy(), blockPrivateNetworks,
                    policy.metrics(), existing));
        }

        builder.interceptors().removeIf(i -> i instanceof SsrfGuardOkHttpInterceptor);
        builder.addInterceptor(new SsrfGuardOkHttpInterceptor(policy, followRedirects, maxRedirects));

        return builder.followRedirects(false).followSslRedirects(false);
    }
}
