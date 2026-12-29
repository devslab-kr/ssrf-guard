package kr.devslab.ssrfguard.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class HostPolicyTest {

    @Test
    void normalises_at_construction() {
        HostPolicy p = new HostPolicy(List.of("API.PARTNER.COM", "café.example.com"), List.of("EXAMPLE.com."));
        assertThat(p.exactHosts()).containsExactlyInAnyOrder("api.partner.com", "xn--caf-dma.example.com");
        assertThat(p.suffixes()).containsExactly("example.com");
    }

    @Test
    void null_entries_are_ignored() {
        HostPolicy p = new HostPolicy(java.util.Arrays.asList("a.com", null, ""), java.util.Arrays.asList(null, "b.com"));
        assertThat(p.exactHosts()).containsExactly("a.com");
        assertThat(p.suffixes()).containsExactly("b.com");
    }

    @Test
    void empty_factory() {
        HostPolicy p = HostPolicy.empty();
        assertThat(p.exactHosts()).isEmpty();
        assertThat(p.suffixes()).isEmpty();
        assertThat(p.allows("anything.com")).isFalse();
    }

    @Test
    void allows_via_exact() {
        HostPolicy p = new HostPolicy(List.of("api.example.com"), List.of());
        assertThat(p.allows("api.example.com")).isTrue();
        assertThat(p.allows("v2.api.example.com")).isFalse();
    }

    @Test
    void allows_via_suffix_subdomain() {
        HostPolicy p = new HostPolicy(List.of(), List.of("example.com"));
        assertThat(p.allows("example.com")).isTrue();
        assertThat(p.allows("api.example.com")).isTrue();
        assertThat(p.allows("badexample.com")).isFalse();
    }

    @Test
    void leading_dot_and_wildcard_suffix_spellings_mean_the_bare_suffix() {
        // ".partner.com" used to crash startup with a bare IDN error and
        // "*.partner.com" was accepted but could never match.
        HostPolicy p = new HostPolicy(List.of(), List.of(".partner.com", "*.Example.org", " *.trimmed.net "));
        assertThat(p.suffixes()).containsExactly("partner.com", "example.org", "trimmed.net");
        assertThat(p.allows("api.partner.com")).isTrue();
        assertThat(p.allows("partner.com")).isTrue();
        assertThat(p.allows("v2.api.example.org")).isTrue();
        assertThat(p.allows("badpartner.com")).isFalse();
        assertThat(p.allows("partner.com.evil.tld")).isFalse();
    }

    @Test
    void other_wildcard_shapes_are_rejected_with_the_entry_and_property_named() {
        for (String bad : List.of("api.*.com", "*partner.com", "partner.*", "*.*.com", "*")) {
            assertThatIllegalArgumentException()
                    .as(bad)
                    .isThrownBy(() -> new HostPolicy(List.of(), List.of(bad)))
                    .withMessageContaining("ssrf.guard.suffixes")
                    .withMessageContaining("'" + bad + "'");
        }
        for (String bad : List.of("*.", ".")) {
            assertThatIllegalArgumentException()
                    .as(bad)
                    .isThrownBy(() -> new HostPolicy(List.of(), List.of(bad)))
                    .withMessageContaining("ssrf.guard.suffixes");
        }
    }

    @Test
    void exact_host_entries_that_can_never_match_are_rejected_with_the_property_named() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new HostPolicy(List.of("*.partner.com"), List.of()))
                .withMessageContaining("ssrf.guard.exact-hosts")
                .withMessageContaining("'*.partner.com'")
                .withMessageContaining("ssrf.guard.suffixes");
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new HostPolicy(List.of(".partner.com"), List.of()))
                .withMessageContaining("ssrf.guard.exact-hosts")
                .withMessageContaining("'.partner.com'");
    }

    @Test
    void host_with_an_overlong_label_is_not_allowed_rather_than_an_error() {
        HostPolicy p = new HostPolicy(List.of("api.example.com"), List.of("example.com"));
        assertThat(p.allows("a".repeat(64) + ".example.com")).isFalse();
    }
}
