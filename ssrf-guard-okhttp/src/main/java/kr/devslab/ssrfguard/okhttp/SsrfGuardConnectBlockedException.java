package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;

import java.io.IOException;

/**
 * Thrown by {@link SsrfGuardSocketFactory} when a socket is about to connect
 * to an address the private-network rule refuses.
 *
 * <p>It is an {@link IOException} on purpose. OkHttp's connection code only
 * expects I/O failures from {@code Socket.connect}: it releases the route and
 * reports them to event listeners in the usual way. An unchecked exception
 * there would skip that bookkeeping. {@link SsrfGuardOkHttpInterceptor} turns
 * this back into a {@code SsrfGuardException} for the caller.
 */
public final class SsrfGuardConnectBlockedException extends IOException {

    private static final long serialVersionUID = 1L;

    private final String host;
    private final String address;

    SsrfGuardConnectBlockedException(String host, String address) {
        super("Blocked connect to a private/loopback address: " + address);
        this.host = host;
        this.address = address;
    }

    public BlockReason reason() {
        return BlockReason.BLOCKED_PRIVATE_IP;
    }

    /** The host string the socket was asked to dial. Never triggers a reverse lookup. */
    public String host() {
        return host;
    }

    /** The literal address that was refused. */
    public String address() {
        return address;
    }
}
