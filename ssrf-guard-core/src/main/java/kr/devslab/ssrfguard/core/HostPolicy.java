package kr.devslab.ssrfguard.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Immutable whitelist of hosts. The two list flavours have different
 * semantics:
 * <ul>
 *   <li>{@link #exactHosts()} — case-insensitive, IDN-normalised string
 *       equality. {@code api.partner.com} matches {@code api.partner.com}
 *       and {@code API.partner.com} but not {@code v2.api.partner.com}.</li>
 *   <li>{@link #suffixes()} — same comparison but also accepts any
 *       subdomain. {@code partner.com} matches itself, {@code api.partner.com},
 *       {@code v2.api.partner.com}, … but <i>not</i> {@code attacker.partner.com.evil}.
 *       The spellings {@code .partner.com} and {@code *.partner.com} are
 *       accepted and mean the same thing.</li>
 * </ul>
 *
 * <p>No other wildcard form is supported. An entry such as {@code api.*.com}
 * or {@code *partner.com} would silently match nothing, so construction
 * rejects it with a message naming the entry.
 *
 * <p>Construction normalises both lists once so the per-request match path
 * is just two string-equals/endsWith comparisons.
 */
public final class HostPolicy {

    private final List<String> exactHosts;
    private final List<String> suffixes;

    public HostPolicy(Collection<String> exactHosts, Collection<String> suffixes) {
        this.exactHosts = freezeNormalised(exactHosts, false);
        this.suffixes = freezeNormalised(suffixes, true);
    }

    public List<String> exactHosts() {
        return exactHosts;
    }

    public List<String> suffixes() {
        return suffixes;
    }

    /** Convenience constructor for empty-whitelist policies (used by tests). */
    public static HostPolicy empty() {
        return new HostPolicy(Collections.emptyList(), Collections.emptyList());
    }

    /** True iff {@code host} matches at least one exact host or suffix. */
    public boolean allows(String host) {
        return NetUtil.hostMatches(host, exactHosts, suffixes);
    }

    private static List<String> freezeNormalised(Collection<String> in, boolean suffix) {
        if (in == null || in.isEmpty()) return List.of();
        String property = suffix ? "ssrf.guard.suffixes" : "ssrf.guard.exact-hosts";
        List<String> out = new ArrayList<>(in.size());
        for (String s : in) {
            if (s == null) continue;
            String entry = s.trim();
            if (suffix) {
                // Both spellings are common in other allowlist formats and
                // mean what a bare suffix already means here.
                if (entry.startsWith("*.")) {
                    entry = entry.substring(2);
                } else if (entry.startsWith(".")) {
                    entry = entry.substring(1);
                }
                if (entry.isEmpty() && !s.isBlank()) {
                    throw new IllegalArgumentException("Invalid " + property + " entry '" + s
                            + "': a suffix needs a domain after the leading '" + s.trim() + "'");
                }
            }
            if (entry.indexOf('*') >= 0) {
                throw new IllegalArgumentException("Invalid " + property + " entry '" + s + "': "
                        + (suffix
                        ? "the only wildcard form is a leading '*.' (same as the bare suffix)"
                        : "wildcards are not supported here; list the domain under ssrf.guard.suffixes "
                        + "to allow its subdomains"));
            }
            String norm;
            try {
                norm = NetUtil.normalizeHost(entry);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid " + property + " entry '" + s
                        + "': not a valid host name (" + e.getMessage() + ")", e);
            }
            if (norm != null && !norm.isEmpty()) out.add(norm);
        }
        return List.copyOf(out);
    }
}
