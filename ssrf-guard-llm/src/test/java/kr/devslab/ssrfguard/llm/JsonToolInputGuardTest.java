package kr.devslab.ssrfguard.llm;

import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * Tests the framework-agnostic core of LLM tool input validation. These
 * tests intentionally do not touch any LLM framework — that's the whole
 * point of extracting this module.
 */
class JsonToolInputGuardTest {

    private static UrlPolicy policy(List<String> exact) {
        return new UrlPolicy(
                Set.of("http", "https"),
                Set.of(-1, 80, 443),
                new HostPolicy(exact, List.of()),
                true,
                true,
                NoOpSsrfGuardMetrics.INSTANCE
        );
    }

    @Test
    void returns_null_when_input_is_blank_or_not_json() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(null)).isNull();
        assertThat(guard.checkOrFormatError("")).isNull();
        assertThat(guard.checkOrFormatError("   ")).isNull();
        assertThat(guard.checkOrFormatError("not json at all")).isNull();
    }

    @Test
    void still_checks_the_first_json_value_when_a_tool_accepts_trailing_input() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String first = "{\"url\":\"https://other.invalid/\"}";
        assertThat(guard.checkOrFormatError(first + " {}")).contains("ssrf_blocked");
    }

    @Test
    void allows_input_without_urls() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError("{\"query\":\"weather today\",\"limit\":5}")).isNull();
    }

    @Test
    void allows_whitelisted_url_in_top_level_field() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError("{\"url\":\"https://api.example.com/v1\"}")).isNull();
    }

    @Test
    void blocks_aws_metadata_url_returns_structured_error() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String err = guard.checkOrFormatError("{\"url\":\"http://169.254.169.254/latest/meta-data/\"}");
        assertThat(err)
                .isNotNull()
                .contains("\"error\":\"ssrf_blocked\"")
                .contains("\"reason\":\"blocked_ip_literal\"")
                .contains("\"url\":\"http://169.254.169.254/latest/meta-data/\"")
                .containsSubsequence("\"error\":", "\"reason\":", "\"url\":", "\"message\":", "\"guidance\":");
    }

    @Test
    void blocks_nested_url_field() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String err = guard.checkOrFormatError("{\"request\":{\"target\":\"https://evil.com/\"},\"timeout\":5}");
        assertThat(err).contains("\"error\":\"ssrf_blocked\"");
    }

    @Test
    void blocks_url_inside_array() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String err = guard.checkOrFormatError("{\"urls\":[\"https://api.example.com/ok\", \"https://evil.com/bad\"]}");
        assertThat(err).contains("\"error\":\"ssrf_blocked\"");
    }

    @Test
    void blocks_obfuscated_ip_literal() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String err = guard.checkOrFormatError("{\"url\":\"http://2130706433/\"}");
        assertThat(err).contains("\"reason\":\"blocked_ip_literal\"");
    }

    @Test
    void throws_when_throw_on_violation_is_true() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), true);
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> guard.checkOrFormatError("{\"url\":\"http://10.0.0.5/\"}"))
                .matches(e -> e.reason() == BlockReason.BLOCKED_IP_LITERAL);
    }

    @Test
    void blocks_uppercase_and_mixed_case_scheme_urls() {
        // URI schemes are case-insensitive; an uppercase scheme must not let a
        // URL skip collection and bypass the policy.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));

        String upper = guard.checkOrFormatError("{\"url\":\"HTTP://169.254.169.254/latest/meta-data/\"}");
        assertThat(upper)
                .isNotNull()
                .contains("\"error\":\"ssrf_blocked\"")
                .contains("\"reason\":\"blocked_ip_literal\"");

        String mixed = guard.checkOrFormatError("{\"request\":{\"target\":\"HtTpS://evil.com/\"}}");
        assertThat(mixed).contains("\"error\":\"ssrf_blocked\"");
    }

    @Test
    void still_allows_whitelisted_url_with_uppercase_scheme() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError("{\"url\":\"HTTPS://api.example.com/v1\"}")).isNull();
    }

    @Test
    void ignores_schemes_without_an_authority() {
        // mailto: and urn: have no host to check and are not URL-fetch
        // surfaces, so collection requires an authority ("://").
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError("{\"to\":\"mailto:user@example.com\"}")).isNull();
        assertThat(guard.checkOrFormatError("{\"id\":\"urn:uuid:abc\"}")).isNull();
    }

    @Test
    void rejects_non_http_schemes_through_the_policy() {
        // Previously these were dropped at the COLLECTION stage and never
        // reached the policy, so they passed the guard in silence — the same
        // shape as the uppercase-scheme bypass fixed in 3.1.1. Collection is
        // now generous and allowedSchemes decides.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));

        assertThat(guard.checkOrFormatError("{\"p\":\"file:///etc/passwd\"}"))
                .contains("\"reason\":\"blocked_scheme\"");
        assertThat(guard.checkOrFormatError("{\"p\":\"gopher://evil.example/\"}"))
                .contains("\"reason\":\"blocked_scheme\"");
        assertThat(guard.checkOrFormatError("{\"p\":\"ftp://evil.example/x\"}"))
                .contains("\"reason\":\"blocked_scheme\"");
    }

    @Test
    void validates_protocol_relative_urls_against_the_host_policy() {
        // "//evil.example/x" inherits the caller's scheme at fetch time, so
        // it is a real fetch target. Judged as https for host purposes.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));

        assertThat(guard.checkOrFormatError("{\"u\":\"//evil.example/x\"}"))
                .contains("\"reason\":\"blocked_host\"");
        assertThat(guard.checkOrFormatError("{\"u\":\"//api.example.com/ok\"}")).isNull();
        // A bare comment-looking string has no host-shaped authority.
        assertThat(guard.checkOrFormatError("{\"note\":\"// just a comment\"}")).isNull();
    }

    @Test
    void validates_whole_string_url_despite_surrounding_whitespace() {
        // " http://10.0.0.5/ " — looksLikeUrl() tolerates the whitespace but
        // java.net.URI does not; the candidate must be trimmed before parsing
        // or the URL skips validation entirely.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String err = guard.checkOrFormatError("{\"url\":\" http://10.0.0.5/ \"}");
        assertThat(err).contains("\"error\":\"ssrf_blocked\"");
    }

    @Test
    void validates_url_whose_path_has_uri_illegal_characters() {
        // '[' is fine for browsers/HTTP clients but java.net.URI throws on
        // it. The parse retry drops the path and validates scheme://authority,
        // so illegal path characters can't smuggle a URL past the policy.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String err = guard.checkOrFormatError("{\"url\":\"http://10.0.0.5/a[0]\"}");
        assertThat(err).contains("\"error\":\"ssrf_blocked\"");

        assertThat(guard.checkOrFormatError("{\"url\":\"https://api.example.com/a[0]\"}")).isNull();
    }

    // --- scanEmbedded ------------------------------------------------------

    @Test
    void default_guard_does_not_scan_embedded_urls() {
        // Documents the opt-in: without scanEmbedded, mid-sentence URLs pass.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(
                "{\"prompt\":\"summarize http://169.254.169.254/latest/meta-data/ please\"}")).isNull();
    }

    @Test
    void scan_embedded_blocks_mid_sentence_url() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        String err = guard.checkOrFormatError(
                "{\"prompt\":\"summarize http://169.254.169.254/latest/meta-data/ please\"}");
        assertThat(err)
                .isNotNull()
                .contains("\"error\":\"ssrf_blocked\"")
                .contains("\"reason\":\"blocked_ip_literal\"");
    }

    @Test
    void scan_embedded_still_flags_whole_string_urls() {
        // Strictly additive over the base scanner.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError("{\"url\":\"https://evil.com/\"}"))
                .contains("\"error\":\"ssrf_blocked\"");
        assertThat(guard.checkOrFormatError("{\"url\":\"https://api.example.com/v1\"}")).isNull();
    }

    @Test
    void scan_embedded_allows_allowlisted_mid_sentence_url() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(
                "{\"prompt\":\"compare https://api.example.com/a and https://api.example.com/b\"}")).isNull();
    }

    @Test
    void scan_embedded_trims_trailing_prose_punctuation() {
        // "…api.example.com." — the sentence's full stop is not part of the
        // host; without trimming, the trailing dot would fail the host
        // allowlist and false-positive.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(
                "{\"prompt\":\"read https://api.example.com.\"}")).isNull();

        String err = guard.checkOrFormatError("{\"prompt\":\"read https://evil.com/x.\"}");
        assertThat(err).contains("\"url\":\"https://evil.com/x\"");
    }

    @Test
    void scan_embedded_keeps_balanced_parentheses_trims_unbalanced() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        // Wiki-style balanced parens survive intact.
        assertThat(guard.checkOrFormatError(
                "{\"prompt\":\"see https://api.example.com/wiki/Foo_(bar) for details\"}")).isNull();
        // A closing paren from the surrounding sentence is trimmed.
        String err = guard.checkOrFormatError("{\"prompt\":\"(see https://evil.com/x)\"}");
        assertThat(err).contains("\"url\":\"https://evil.com/x\"");
    }

    @Test
    void scan_embedded_catches_url_glued_to_preceding_text() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        String err = guard.checkOrFormatError("{\"prompt\":\"visit seehttp://evil.com now\"}");
        assertThat(err).contains("\"error\":\"ssrf_blocked\"");
    }

    @Test
    void scan_embedded_stops_at_quotes_and_angle_brackets() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        String err = guard.checkOrFormatError("{\"note\":\"link: <https://evil.com/x> in markup\"}");
        assertThat(err).contains("\"url\":\"https://evil.com/x\"");
    }

    @Test
    void scan_embedded_catches_uppercase_scheme_mid_sentence() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        String err = guard.checkOrFormatError(
                "{\"prompt\":\"fetch HTTP://169.254.169.254/latest/ now\"}");
        assertThat(err).contains("\"reason\":\"blocked_ip_literal\"");
    }

    @Test
    void scan_embedded_accessor_reflects_flag() {
        assertThat(new JsonToolInputGuard(policy(List.of())).scanEmbedded()).isFalse();
        assertThat(new JsonToolInputGuard(policy(List.of()), false, true).scanEmbedded()).isTrue();
    }

    // --- URL-shaped values java.net.URI cannot read ------------------------

    private static String json(String value) {
        return "{\"url\":" + tools.jackson.databind.json.JsonMapper.builder().build().writeValueAsString(value) + "}";
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // WHATWG clients end the authority at the backslash and fetch
            // the metadata address; java.net.URI cannot parse the authority
            // at all, and that used to mean "skip".
            "http://169.254.169.254\\@api.example.com/latest",
            "http://localhost\\.api.example.com/",
            "http://api.example.com\\@169.254.169.254/",
            "https://api.example.com\\evil.example/",
            // Not readable by any parser, but URL-shaped: blocked, not skipped.
            "http://exa mple.com/",
            "http://[::1/",
            "http://%zz/",
    })
    void url_shaped_value_with_an_unreadable_authority_is_blocked(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value)))
                .as(value)
                .contains("ssrf_blocked")
                .contains("blocked_host");
    }

    @Test
    void unreadable_authority_throws_when_throw_on_violation_is_true() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), true);
        assertThatExceptionOfType(SsrfGuardException.class)
                .isThrownBy(() -> guard.checkOrFormatError(json("http://169.254.169.254\\@api.example.com/")))
                .matches(e -> e.reason() == BlockReason.BLOCKED_HOST);
    }

    @Test
    void backslash_after_the_authority_does_not_block_an_allowlisted_url() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json("https://api.example.com/a\\b?c=\\d"))).isNull();
    }

    // --- lenient spellings of special schemes ------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
            "http:/169.254.169.254/latest",          // one slash
            "http:///169.254.169.254/latest",        // three
            "http:\\\\169.254.169.254/latest",       // backslashes
            "http:/\\169.254.169.254/latest",
            "http:169.254.169.254/latest",           // none
            "https:evil.example",
            "HTTP:/evil.example/",
            "ws:/evil.example/socket",
            "wss:evil.example",
            "ftp:/evil.example/file",
            "\u00a0http://evil.example/",            // NBSP, not removed by String.trim()
            "\u3000http://evil.example/\u2003",      // ideographic space, em space
            "\ufeffhttp://evil.example/",            // BOM
            "\u0001http://evil.example/\u001f",      // C0 controls
            "ht\ntp://evil.example/",                // newline inside the scheme
            "h\tttp://evil.example/",
            "http:\r\n//evil.example/",
            "http://evil\n.example/",
            "\thttp:\\/evil.example",
    })
    void lenient_spellings_of_special_schemes_are_validated(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value)))
                .as(value)
                .contains("ssrf_blocked");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https:/api.example.com/v1",
            "https:\\\\api.example.com/v1",
            "https:api.example.com",
            "\u00a0https://api.example.com/v1\u3000",
            "ht\ntps://api.example.com/v1",
    })
    void lenient_spellings_pointing_at_an_allowlisted_host_are_allowed(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNull();
    }

    @Test
    void reported_url_is_the_normalised_spelling() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json("http:\\\\169.254.169.254/latest")))
                .contains("\"url\":\"http://169.254.169.254/latest\"");
        // A canonical URL is reported exactly as written.
        assertThat(guard.checkOrFormatError(json("  HTTP://Evil.example/a  ")))
                .contains("\"url\":\"HTTP://Evil.example/a\"");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "mailto:someone@evil.example",
            "urn:isbn:0451450523",
            "data:text/plain;base64,SGVsbG8=",
            "tel:+1-555-0100",
            "file:/etc/passwd",          // single-slash file: is not collected (see class docs)
            "http:",                     // a bare scheme names nothing
            "https://",
            "https: the secure variant", // prose
            "HTTP: The Definitive Guide",
            "http: see the docs/page?x=a@b",   // an @ after the path starts is not userinfo
            "note: http is fine",
            "C:\\Users\\me",
            "12:30",
    })
    void values_that_are_not_fetchable_urls_stay_ignored(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http: x@169.254.169.254/latest",        // the space lands in userinfo for a lenient parser
            "https: note@169.254.169.254",
            "http:\u00a0169.254.169.254/",           // only U+0020 reads as prose
            "http:\u3000169.254.169.254/",
            "http:\u200b169.254.169.254/",
    })
    void a_space_after_the_scheme_does_not_hide_a_host(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNotNull();
    }

    @Test
    void overlong_dns_label_is_reported_as_a_blocked_host() {
        // IDN.toASCII throws IllegalArgumentException on a 64-character
        // label; that used to escape the guard instead of producing the
        // error payload.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        String url = "https://" + "a".repeat(64) + ".example.com/";
        assertThat(guard.checkOrFormatError(json(url))).contains("ssrf_blocked").contains("blocked_host");
    }

    // --- the same spellings in embedded scanning ---------------------------

    @ParameterizedTest
    @ValueSource(strings = {
            "please fetch http:/169.254.169.254/latest now",
            "please fetch http:\\\\169.254.169.254/latest now",
            "please fetch http:169.254.169.254 now",
            "open (wss:evil.example) first",
            "see http://169.254.169.254\\@api.example.com/x for details",
            "see https://api.example.com\\@evil.example/x for details",
    })
    void scan_embedded_validates_lenient_and_ambiguous_spellings(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(json(value))).as(value).contains("ssrf_blocked");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "returned rows:5 and views:10",        // "ws:" inside a word is not a scheme
            "the news:today feed",
            "use the https: prefix, or http: if you must.",
            "ratio 16:9, time 12:30",
            "line one\nhttps://api.example.com/v1\nline three",
            "tab\tseparated\thttps:/api.example.com/v1",
    })
    void scan_embedded_does_not_invent_urls_from_prose(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNull();
    }

    // --- wrapper prefixes java.net.URL unwraps ------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
            "url:http://169.254.169.254/latest",     // java.net.URL drops the prefix
            "URL:http://169.254.169.254/latest",
            " url:http://169.254.169.254/latest",
            "url:http:/169.254.169.254/latest",      // a lenient spelling inside
            "url:url:http://169.254.169.254/latest",
            "jar:http://169.254.169.254/x.jar!/",
            "JAR:https://evil.example/lib.jar!/a.class",
            "jar:url:http://169.254.169.254/x.jar!/",
            "url:jar:http://169.254.169.254/x.jar!/",
            "jar:file:///tmp/lib.jar!/a.class",      // the inner scheme is judged by the policy
            "url:http://169.254.169.254\\@api.example.com/",
    })
    void urls_behind_a_url_or_jar_prefix_are_validated(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value))).as(value).contains("ssrf_blocked");
    }

    @Test
    void url_prefixed_ip_literal_is_reported_with_the_inner_url() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json("url:http://169.254.169.254/latest")))
                .contains("blocked_ip_literal")
                .contains("\"url\":\"http://169.254.169.254/latest\"");
        assertThat(guard.checkOrFormatError(json("jar:http://169.254.169.254/x.jar!/")))
                .contains("blocked_ip_literal");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "url:https://api.example.com/v1",
            "jar:https://api.example.com/lib.jar!/a.class",
    })
    void wrapped_urls_pointing_at_an_allowlisted_host_are_allowed(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "url:",
            "url: see the link below",
            "url:mailto:someone@evil.example",
            "jar:",
            "jar:lib.jar!/a.class",
            "jar: the archive format",
    })
    void wrapper_prefixes_without_a_fetchable_url_stay_ignored(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNull();
    }

    @Test
    void a_wrapper_scheme_with_its_own_authority_is_still_validated() {
        // "url://host" is not something java.net.URL fetches, but it was a
        // candidate before the prefix was unwrapped and must stay one.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")));
        assertThat(guard.checkOrFormatError(json("url://evil.example/x"))).contains("ssrf_blocked");
        assertThat(guard.checkOrFormatError(json("jar://evil.example/x"))).contains("ssrf_blocked");
    }

    @Test
    void scan_embedded_finds_the_url_behind_a_wrapper_prefix() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(json("load url:http://169.254.169.254/latest now")))
                .contains("blocked_ip_literal");
        assertThat(guard.checkOrFormatError(json("load jar:http:/169.254.169.254/x.jar!/ now")))
                .contains("blocked_ip_literal");
    }

    // --- scan time on long arguments ----------------------------------------

    static Stream<String> longArgumentsWithoutAForbiddenUrl() {
        int n = 200_000;
        return Stream.of(
                "a".repeat(n),                                  // one long scheme-shaped run
                "//" + "a".repeat(n),
                "a.".repeat(n / 2),
                "a:".repeat(n / 2),
                "(//a ".repeat(n / 5),
                "(//[a".repeat(n / 5),                          // bracketed hosts never closed
                "1://.".repeat(n / 5),                          // separators with no scheme
                "url:".repeat(n / 4),                           // wrapper prefixes around nothing
                "https://api.example.com/" + ")".repeat(n),     // unbalanced tail to trim
                "https://api.example.com/" + ".".repeat(n),
                "x ://".repeat(n / 5));
    }

    @ParameterizedTest(name = "[{index}]")
    @MethodSource("longArgumentsWithoutAForbiddenUrl")
    void scan_embedded_time_grows_linearly_with_argument_length(String value) {
        // The scheme scan used to restart at every character and run to the
        // end of the run each time: 40,000 characters took about 20 seconds.
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertTimeoutPreemptively(Duration.ofSeconds(10),
                () -> assertThat(guard.checkOrFormatError(json(value))).isNull());
    }

    @Test
    void scan_embedded_still_finds_a_url_at_the_end_of_a_long_argument() {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        String value = "a".repeat(200_000) + " http://169.254.169.254/latest";
        assertTimeoutPreemptively(Duration.ofSeconds(10),
                () -> assertThat(guard.checkOrFormatError(json(value))).contains("blocked_ip_literal"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "seehttp://evil.example/x",              // glued to a word: unknown scheme, fails closed
            "1http://evil.example/x",                // a scheme starts at its first letter
            "a+b.c-d://evil.example/x",
            "(https://evil.example/a_(b))",
            "first https://api.example.com/v1, then gopher://evil.example/",
    })
    void scan_embedded_scheme_scan_keeps_its_matches(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(json(value))).as(value).contains("ssrf_blocked");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "://nothing before the separator",
            "123://digits are not a scheme",
            "see https://api.example.com/wiki/Foo_(bar).",
            "(see https://api.example.com/v1)",
            "https://api.example.com/?next=http://evil.example/",   // one URL; the query is the allowlisted host's
            "[https://api.example.com/v1], {https://api.example.com/v2}.",
    })
    void scan_embedded_scheme_scan_keeps_its_non_matches(String value) {
        var guard = new JsonToolInputGuard(policy(List.of("api.example.com")), false, true);
        assertThat(guard.checkOrFormatError(json(value))).as(value).isNull();
    }
}
