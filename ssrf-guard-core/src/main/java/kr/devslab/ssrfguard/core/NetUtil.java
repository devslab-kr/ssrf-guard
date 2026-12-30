package kr.devslab.ssrfguard.core;

import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;

/**
 * Host-string and IP-classification helpers. Used by every guard component —
 * deliberately stateless / static so wrappers in non-Spring modules can
 * lean on it without dragging in a {@code @Component}.
 */
public final class NetUtil {
    private NetUtil() {}

    /**
     * True for any address consumers are usually trying to keep their service
     * from reaching:
     * <ul>
     *   <li>loopback ({@code 127.0.0.0/8}, {@code ::1})</li>
     *   <li>link-local ({@code 169.254.0.0/16} — incl. AWS metadata {@code 169.254.169.254}; {@code fe80::/10})</li>
     *   <li>RFC-1918 site-local + the {@code 0.0.0.0/8} wildcard range</li>
     *   <li>multicast, broadcast and the reserved {@code 240.0.0.0/4} block</li>
     *   <li>carrier-grade NAT ({@code 100.64.0.0/10}), benchmark ({@code 198.18.0.0/15})
     *       and IETF protocol assignments ({@code 192.0.0.0/24})</li>
     *   <li>IPv6 unique-local ({@code fc00::/7})</li>
     *   <li>IPv4-mapped, IPv4-translated ({@code ::ffff:0:0:0/96}), IPv4-compatible,
     *       6to4 and well-known NAT64 addresses whose embedded IPv4 address
     *       matches the same policy.</li>
     *   <li>Local-use translation space ({@code 64:ff9b:1::/48}) and Teredo
     *       addresses with a blocked server or decoded client address.</li>
     * </ul>
     * The list is hand-rolled rather than relying solely on
     * {@code isSiteLocalAddress()} because the JDK helper misses several
     * categories an SSRF attacker would want.
     */
    public static boolean isPrivateOrLocal(InetAddress addr) {
        if (addr == null) return false;
        if (addr.isLoopbackAddress() || addr.isAnyLocalAddress() || addr.isLinkLocalAddress()) return true;
        if (addr.isMulticastAddress()) return true;
        if (addr.isSiteLocalAddress()) return true;

        if (addr instanceof Inet4Address a4) {
            return isPrivateIpv4(readInt32(a4.getAddress(), 0));
        } else if (addr instanceof Inet6Address a6) {
            byte[] b = a6.getAddress();
            if (a6.isIPv4CompatibleAddress() || isIpv4MappedV6(b) || isIpv4TranslatedV6(b)) {
                return isPrivateIpv4(readInt32(b, 12));
            }
            int prefix = readInt32(b, 0);
            if (prefix == 0x0064FF9B) {
                // RFC 8215 §5: local-use 64:ff9b:1::/48 has no fixed IPv4
                // layout. Block that /48 even when the tail looks public.
                if (b[4] == 0 && b[5] == 1) return true;
                // RFC 6052: only the exact well-known /96 has this layout.
                if (readInt32(b, 4) == 0 && readInt32(b, 8) == 0) {
                    return isPrivateIpv4(readInt32(b, 12));
                }
            }
            if (prefix == 0x20010000) {
                // RFC 4380 §4: Teredo server in cleartext, client bits inverted.
                return isPrivateIpv4(readInt32(b, 4)) || isPrivateIpv4(~readInt32(b, 12));
            }
            if ((prefix >>> 16) == 0x2002) {
                return isPrivateIpv4(readInt32(b, 2)); // 6to4
            }
            if ((b[0] & (byte) 0xFE) == (byte) 0xFC) return true;                          // fc00::/7 ULA
            if ((b[0] == (byte) 0xFE) && ((b[1] & (byte) 0xC0) == (byte) 0x80)) return true; // fe80::/10 link-local
            return (b[0] & 0xFF) == 0xFF;                                                  // ff00::/8 multicast
        }
        return false;
    }

    private static boolean isIpv4MappedV6(byte[] b) {
        for (int i = 0; i < 10; i++) if (b[i] != 0) return false;
        return (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF;
    }

    // RFC 2765 section 2.1 / RFC 7915: ::ffff:0:a.b.c.d. A SIIT translator on the
    // path delivers these to the embedded IPv4 address.
    private static boolean isIpv4TranslatedV6(byte[] b) {
        for (int i = 0; i < 8; i++) if (b[i] != 0) return false;
        return (b[8] & 0xFF) == 0xFF && (b[9] & 0xFF) == 0xFF && b[10] == 0 && b[11] == 0;
    }

    // Four bytes in network order, including fields at unaligned offsets.
    private static int readInt32(byte[] b, int offset) {
        return ((b[offset] & 0xFF) << 24) | ((b[offset + 1] & 0xFF) << 16)
                | ((b[offset + 2] & 0xFF) << 8) | (b[offset + 3] & 0xFF);
    }

    private static boolean isPrivateIpv4(int i) {
        if (inRange(i, 0x00000000, 8)) return true;  // 0.0.0.0/8
        if (inRange(i, 0x0A000000, 8)) return true;  // 10.0.0.0/8 (RFC 1918)
        if (inRange(i, 0x64400000, 10)) return true; // 100.64.0.0/10 (CGNAT)
        if (inRange(i, 0x7F000000, 8)) return true;  // 127.0.0.0/8 loopback
        if (inRange(i, 0xA9FE0000, 16)) return true; // 169.254.0.0/16 link-local
        if (inRange(i, 0xAC100000, 12)) return true; // 172.16.0.0/12 (RFC 1918)
        if (inRange(i, 0xC0000000, 24)) return true; // 192.0.0.0/24 (IETF protocol assignments)
        if (inRange(i, 0xC0A80000, 16)) return true; // 192.168.0.0/16 (RFC 1918)
        if (inRange(i, 0xC6120000, 15)) return true; // 198.18.0.0/15 (benchmark)
        if (inRange(i, 0xE0000000, 4)) return true;  // 224.0.0.0/4 (including embedded multicast)
        return inRange(i, 0xF0000000, 4);            // 240.0.0.0/4 reserved, incl. 255.255.255.255 broadcast
    }

    private static boolean inRange(int ip, int base, int prefixLen) {
        int mask = (prefixLen == 0) ? 0 : ~((1 << (32 - prefixLen)) - 1);
        return (ip & mask) == (base & mask);
    }

    /**
     * Normalises a host to its ASCII (Punycode) form so internationalised
     * hostnames (IDN) compare correctly against the configured whitelist.
     * Lowercase is applied by {@link #hostMatches}.
     *
     * <p>Trims a trailing dot ({@code example.com.} → {@code example.com}) so
     * an attacker can't sneak the FQDN absolute form past a string-equality
     * whitelist.
     *
     * @throws IllegalArgumentException when the host is not a valid IDN, for
     *         example a label longer than 63 characters. Request-time callers
     *         that must not leak this use {@link #hostMatches}, which treats
     *         such a host as matching nothing.
     */
    public static String normalizeHost(String host) {
        if (host == null) return null;
        String h = host.trim();
        if (h.isEmpty()) return h;
        // Strip IPv6 brackets so callers comparing host strings see the same
        // form they configured (config rarely includes brackets).
        if (h.startsWith("[") && h.endsWith("]") && h.length() > 2) {
            h = h.substring(1, h.length() - 1);
        }
        // Trailing dot is the absolute-FQDN marker. Equivalent to the bare
        // form for DNS but unequal for plain string comparison — strip it.
        if (h.endsWith(".") && h.length() > 1) {
            h = h.substring(0, h.length() - 1);
        }
        // IDN.toASCII rejects IP literals on some JDKs; the looksLikeIpLiteral
        // check above keeps IDN out of the path for those.
        if (looksLikeIpLiteral(h)) {
            return h.toLowerCase(Locale.ROOT);
        }
        return IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
    }

    /**
     * True iff {@code host} is in {@code exactHosts} (case-insensitive, IDN-
     * normalised), or {@code host} ends with a label of one of {@code suffixes}.
     * "Ends with a label" means the suffix matches either the whole host or
     * is preceded by a dot — {@code partner.example.com} is in
     * {@code example.com} but {@code badexample.com} is not.
     */
    public static boolean hostMatches(String host, Iterable<String> exactHosts, Iterable<String> suffixes) {
        if (host == null) return false;
        String h;
        try {
            h = normalizeHost(host);
        } catch (IllegalArgumentException e) {
            // IDN.toASCII refuses the host (a label over 63 characters, a
            // disallowed code point). No allowlist entry can equal a name
            // that is not a valid host, so it matches nothing and the caller
            // reports an ordinary blocked host instead of leaking this.
            return false;
        }
        for (String e : exactHosts) {
            if (h.equals(normalizeHost(e))) return true;
        }
        for (String s : suffixes) {
            String suf = normalizeHost(s);
            if (h.equals(suf) || h.endsWith("." + suf)) return true;
        }
        return false;
    }

    /**
     * True if {@code host} appears to be an IP literal in any common form
     * — dotted decimal ({@code 127.0.0.1}), bare decimal ({@code 2130706433}),
     * hex ({@code 0x7f000001}), partially-shortened ({@code 127.1}), or
     * IPv6 (contains {@code :}).
     *
     * <p><b>Why this matters.</b> Java's {@code URI.getHost()} returns the
     * host as-is — it doesn't know whether {@code 2130706433} is "decimal
     * IP literal" or "weird hostname." {@code InetAddress.getByName()} then
     * parses several obfuscated forms as IPs (Java has historically been
     * lenient here), which means a whitelist of {@code example.com} that
     * doesn't reject IP-literal forms upfront can be bypassed via
     * {@code http://2130706433/} → {@code 127.0.0.1}.
     *
     * <p>Most production whitelists are <i>domain names</i>; allowing any
     * IP literal at all is rare. The {@code rejectIpLiteralHosts} policy
     * (default on) uses this method to refuse the entire class.
     */
    public static boolean looksLikeIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        String h = host;
        if (h.startsWith("[") && h.endsWith("]")) {
            // Bracketed → must be IPv6.
            return true;
        }
        if (h.contains(":")) {
            // Bare colon outside brackets is unambiguous IPv6.
            return true;
        }
        // Pure decimal — 4294967295 max for IPv4 in bare form. Hostnames
        // with all-digit labels are technically legal (and used internally
        // by some test harnesses), so this triggers only when no dot is
        // present OR every label is numeric.
        if (h.matches("^\\d+$")) return true;
        // Hex literal: 0x7f.0.0.1, 0x7f000001
        if (h.matches("^0[xX][0-9a-fA-F.]+$")) return true;
        // Octal-style leading-zero (0177.0.0.1) — InetAddress on older JDKs
        // parses this as octal.
        if (h.matches("^0[0-9.]+$")) return true;
        // Standard dotted IPv4
        if (h.matches("^\\d{1,3}(\\.\\d{1,3}){1,3}$")) return true;
        return false;
    }
}
