package kr.devslab.ssrfguard.okhttp;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.NetUtil;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.SocketFactory;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;

/**
 * Connect-time gate: sockets from this factory refuse to connect to a
 * private, loopback, link-local or otherwise local address.
 *
 * <h2>Why a third layer</h2>
 * {@link SsrfGuardOkHttpDns} filters resolved addresses, but OkHttp never
 * calls {@code Dns} for a host that is already an IP literal, and a
 * {@code Dns} set later on the builder replaces it entirely. The address
 * handed to {@code Socket.connect} is the one fact every route shares, so
 * this is the last place the rule can be enforced and the only one that
 * covers IP literals, a replaced resolver and DNS rebinding alike.
 *
 * <p>The check applies to the address actually dialled. With an HTTP proxy
 * that is the proxy, not the origin: a proxy on a private address is refused,
 * and the origin's address is never visible to the client. OkHttp opens SOCKS
 * connections without consulting the socket factory, so those are not covered.
 *
 * <p>Sockets are plain {@link Socket} instances with {@code connect}
 * overridden; nothing else about them differs from the JDK default factory.
 */
public final class SsrfGuardSocketFactory extends SocketFactory {

    private static final Logger log = LoggerFactory.getLogger(SsrfGuardSocketFactory.class);

    private final boolean blockPrivate;
    private final SsrfGuardMetrics metrics;

    public SsrfGuardSocketFactory(boolean blockPrivate, SsrfGuardMetrics metrics) {
        this.blockPrivate = blockPrivate;
        this.metrics = (metrics == null) ? NoOpSsrfGuardMetrics.INSTANCE : metrics;
    }

    public SsrfGuardSocketFactory(boolean blockPrivate) {
        this(blockPrivate, NoOpSsrfGuardMetrics.INSTANCE);
    }

    public boolean blockPrivate() {
        return blockPrivate;
    }

    @Override
    public Socket createSocket() {
        return new GuardedSocket();
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return connected(new InetSocketAddress(host, port), null);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        return connected(new InetSocketAddress(host, port), new InetSocketAddress(localHost, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return connected(new InetSocketAddress(host, port), null);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
            throws IOException {
        return connected(new InetSocketAddress(address, port), new InetSocketAddress(localAddress, localPort));
    }

    private Socket connected(InetSocketAddress remote, InetSocketAddress local) throws IOException {
        Socket socket = createSocket();
        try {
            if (local != null) socket.bind(local);
            socket.connect(remote);
            return socket;
        } catch (IOException | RuntimeException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // the connect failure is the one worth reporting
            }
            throw e;
        }
    }

    private void check(SocketAddress endpoint) throws SsrfGuardConnectBlockedException {
        if (!blockPrivate || !(endpoint instanceof InetSocketAddress target)) return;
        InetAddress address = target.getAddress();
        // Unresolved: Socket.connect fails with UnknownHostException by itself.
        if (address == null || !NetUtil.isPrivateOrLocal(address)) return;
        String host = target.getHostString();
        metrics.recordBlocked(BlockReason.BLOCKED_PRIVATE_IP, null, host);
        log.warn("ssrf-guard: blocked OkHttp connect — private/loopback address (host={}, address={})",
                host, address.getHostAddress());
        throw new SsrfGuardConnectBlockedException(host, address.getHostAddress());
    }

    private final class GuardedSocket extends Socket {

        @Override
        public void connect(SocketAddress endpoint) throws IOException {
            connect(endpoint, 0);
        }

        @Override
        public void connect(SocketAddress endpoint, int timeout) throws IOException {
            check(endpoint);
            super.connect(endpoint, timeout);
        }
    }
}
