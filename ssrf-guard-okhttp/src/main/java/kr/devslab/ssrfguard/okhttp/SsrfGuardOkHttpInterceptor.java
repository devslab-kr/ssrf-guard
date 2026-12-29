package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.RedirectGuard;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import okhttp3.HttpUrl;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.Response;
import org.jetbrains.annotations.NotNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * OkHttp application {@link Interceptor} that runs the {@link UrlPolicy} on
 * the request URL before dispatch and, when asked to, follows redirects
 * itself so every hop is validated before a connection to it is attempted.
 *
 * <h2>Install it through {@link SsrfGuardOkHttp#harden}</h2>
 * <pre>{@code
 * OkHttpClient client = SsrfGuardOkHttp
 *     .harden(new OkHttpClient.Builder(), urlPolicy)
 *     .build();
 * }</pre>
 *
 * <h2>Why the interceptor alone is not enough</h2>
 * OkHttp follows redirects <i>below</i> application interceptors. On a client
 * that still has {@code followRedirects} on, this class sees the first
 * request and the final response and nothing in between. OkHttp also skips
 * its {@code Dns} for IP-literal hosts, so a 302 from an allowlisted host to
 * {@code http://169.254.169.254/} is followed with no check from either
 * layer. A network interceptor is not the fix: OkHttp calls those after the
 * connection is open, and for SSRF the connection is the attack.
 *
 * <p>So the hardened setup disables OkHttp's own following and this
 * interceptor drives the loop, with the semantics the {@code jdkhttp}
 * adapter uses: only 301, 302, 303, 307 and 308 with a nonblank
 * {@code Location} are redirects; 303 turns anything but GET and HEAD into
 * GET, 301 and 302 turn POST into GET, and the body is dropped on those
 * changes; {@code Authorization}, {@code Proxy-Authorization} and
 * {@code Cookie} are stripped when a hop crosses an origin; the chain is
 * bounded by {@code maxRedirects}. Each hop passes
 * {@link RedirectGuard#validateHop} first.
 *
 * <h2>The single-argument constructor</h2>
 * {@code new SsrfGuardOkHttpInterceptor(policy)} keeps its original contract:
 * it validates the request and does not follow anything. It cannot tell a
 * client whose redirects were turned off on purpose from one that was simply
 * never hardened, so it leaves a 3xx alone. On a client that follows
 * redirects itself it can only act after the fact: when the response comes
 * back, every hop OkHttp followed is checked and a violation fails the call
 * with {@code blocked_redirect}. The request to that hop has already been
 * sent by then, which is why a one-time WARN asks for the hardened setup.
 */
public final class SsrfGuardOkHttpInterceptor implements Interceptor {

    /** Chain bound, matching the {@code jdkhttp} adapter and the JS sibling's {@code maxRedirects}. */
    public static final int DEFAULT_MAX_REDIRECTS = 5;

    private static final Logger log = LoggerFactory.getLogger(SsrfGuardOkHttpInterceptor.class);
    private static final AtomicBoolean AUTO_FOLLOW_WARNED = new AtomicBoolean();

    private final UrlPolicy policy;
    private final boolean followRedirects;
    private final int maxRedirects;

    /**
     * Validates the request URL only. See the class documentation for what
     * that leaves open on a client that follows redirects itself, and prefer
     * {@link SsrfGuardOkHttp#harden}.
     */
    public SsrfGuardOkHttpInterceptor(UrlPolicy policy) {
        this(policy, false, DEFAULT_MAX_REDIRECTS);
    }

    /**
     * @param followRedirects follow 3xx responses here, validating each hop.
     *                        Only meaningful on a client built with
     *                        {@code followRedirects(false)} and
     *                        {@code followSslRedirects(false)}; otherwise
     *                        OkHttp has already followed the redirect by the
     *                        time this interceptor sees a response.
     * @param maxRedirects    hops allowed. With {@code 0}, a redirect with a
     *                        nonblank Location fails with
     *                        {@link BlockReason#BLOCKED_REDIRECT}.
     */
    public SsrfGuardOkHttpInterceptor(UrlPolicy policy, boolean followRedirects, int maxRedirects) {
        if (maxRedirects < 0) throw new IllegalArgumentException("maxRedirects must be >= 0");
        this.policy = policy;
        this.followRedirects = followRedirects;
        this.maxRedirects = maxRedirects;
    }

    @NotNull
    @Override
    public Response intercept(@NotNull Chain chain) throws IOException {
        Request current = chain.request();
        policy.validate(policyUri(current.url()));
        for (int hop = 0; ; hop++) {
            Response response = proceed(chain, current);
            Request next;
            try {
                checkHopsFollowedByClient(response);
                next = followRedirects ? nextHop(current, response, hop) : null;
            } catch (RuntimeException e) {
                response.close();
                throw e;
            }
            if (next == null) return response;
            // The intermediate body is never read: OkHttp requires it closed
            // before the chain is used again.
            response.close();
            current = next;
        }
    }

    public UrlPolicy policy() {
        return policy;
    }

    public boolean followRedirects() {
        return followRedirects;
    }

    public int maxRedirects() {
        return maxRedirects;
    }

    private Response proceed(Chain chain, Request request) throws IOException {
        try {
            return chain.proceed(request);
        } catch (IOException e) {
            SsrfGuardConnectBlockedException blocked = findConnectBlock(e, 0);
            if (blocked == null) throw e;
            // Already counted and logged by the socket factory.
            SsrfGuardException translated = new SsrfGuardException(blocked.reason(),
                    request.url().scheme(), request.url().host(), blocked.getMessage());
            translated.initCause(e);
            throw translated;
        }
    }

    // OkHttp may hand back the connect failure itself, wrap it in a
    // ConnectException, or attach it as suppressed after trying other routes.
    private static SsrfGuardConnectBlockedException findConnectBlock(Throwable t, int depth) {
        if (t == null || depth > 8) return null;
        if (t instanceof SsrfGuardConnectBlockedException blocked) return blocked;
        SsrfGuardConnectBlockedException found = findConnectBlock(t.getCause(), depth + 1);
        if (found != null) return found;
        for (Throwable s : t.getSuppressed()) {
            found = findConnectBlock(s, depth + 1);
            if (found != null) return found;
        }
        return null;
    }

    /**
     * A response with a prior response whose URL differs means OkHttp
     * followed a redirect below this interceptor. Nothing validated those
     * hops, so they are validated now and the call fails if any of them
     * breaks the policy. This is damage limitation, not prevention: the
     * request to the hop has already been made.
     */
    private void checkHopsFollowedByClient(Response response) {
        Deque<HttpUrl> followed = new ArrayDeque<>();
        for (Response r = response; r.priorResponse() != null; r = r.priorResponse()) {
            HttpUrl to = r.request().url();
            // Auth challenges and retries also leave a prior response, with
            // the URL unchanged.
            if (!to.equals(r.priorResponse().request().url())) followed.addFirst(to);
        }
        if (followed.isEmpty()) return;
        if (AUTO_FOLLOW_WARNED.compareAndSet(false, true)) {
            log.warn("ssrf-guard: this OkHttpClient follows redirects itself, so redirect hops are only "
                    + "checked after OkHttp has already requested them. Build the client with "
                    + "SsrfGuardOkHttp.harden(builder, policy) to validate each hop before connecting. "
                    + "(logged once)");
        }
        for (HttpUrl hop : followed) {
            RedirectGuard.validateHop(policy, policyUri(hop));
        }
    }

    /**
     * Build the next hop's request, or {@code null} when the response is not
     * a redirect to follow. The target has passed the full policy before
     * this returns, so nothing produced here is sent unvalidated.
     */
    private Request nextHop(Request current, Response response, int hop) {
        int status = response.code();
        String location = switch (status) {
            case 301, 302, 303, 307, 308 -> response.header("Location");
            default -> null;
        };
        if (location == null || location.isBlank()) return null;

        HttpUrl from = current.url();
        if (hop >= maxRedirects) {
            throw blockedRedirect(from, "Too many redirects: " + maxRedirects);
        }

        // Resolved by OkHttp's own parser, and the result is the object
        // OkHttp will dial: what is validated is what gets connected to.
        HttpUrl target = from.resolve(location.trim());
        if (target == null) {
            // Unparseable, or a scheme HttpUrl does not model (anything but
            // http and https). Neither can be followed.
            throw blockedRedirect(from, "Blocked redirect: location is not a followable http(s) URL");
        }
        URI targetUri = policyUri(target);
        RedirectGuard.validateHop(policy, targetUri);

        String method = current.method();
        boolean toGet = RedirectGuard.downgradesToGet(status, method);
        if (!toGet && current.body() != null && current.body().isOneShot()) {
            // The body cannot be sent twice; hand the 3xx back, as OkHttp does.
            return null;
        }
        boolean crossOrigin = RedirectGuard.crossOrigin(policyUri(from), targetUri);

        Request.Builder builder = current.newBuilder().url(target);
        if (toGet) builder.method("GET", null);
        for (String name : current.headers().names()) {
            String lower = name.toLowerCase(Locale.ROOT);
            // Content-* and Transfer-Encoding describe a body that is not
            // being replayed, and credentials must not cross an origin.
            boolean describesDroppedBody = toGet
                    && (lower.startsWith("content-") || lower.equals("transfer-encoding"));
            if (describesDroppedBody || (crossOrigin && RedirectGuard.isCredentialHeader(name))) {
                builder.removeHeader(name);
            }
        }
        return builder.build();
    }

    /**
     * The {@link URI} the policy judges. {@code HttpUrl} is what OkHttp
     * connects with, so if the two views ever disagree on the host the URL
     * is refused rather than validated under one reading and dialled under
     * the other.
     */
    private URI policyUri(HttpUrl url) {
        URI uri;
        try {
            uri = url.uri();
        } catch (RuntimeException e) {
            throw blocked(BlockReason.BLOCKED_HOST, url, "URL cannot be represented as a URI");
        }
        String host = uri.getHost();
        if (host != null) {
            String bare = host.startsWith("[") && host.endsWith("]")
                    ? host.substring(1, host.length() - 1) : host;
            if (!bare.equalsIgnoreCase(url.host())) {
                throw blocked(BlockReason.BLOCKED_HOST, url, "URL host is ambiguous between parsers");
            }
        }
        return uri;
    }

    private SsrfGuardException blockedRedirect(HttpUrl from, String message) {
        return blocked(BlockReason.BLOCKED_REDIRECT, from, message);
    }

    private SsrfGuardException blocked(BlockReason reason, HttpUrl url, String message) {
        policy.metrics().recordBlocked(reason, url.scheme(), url.host());
        log.warn("ssrf-guard: {} (reason={}, scheme={}, host={})",
                message, reason.label(), url.scheme(), url.host());
        return new SsrfGuardException(reason, url.scheme(), url.host(), message);
    }
}
