package kr.devslab.ssrfguard.llm;

import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectReader;
import tools.jackson.databind.json.JsonMapper;
import kr.devslab.ssrfguard.core.BlockReason;
import kr.devslab.ssrfguard.core.SsrfGuardException;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Default {@link ToolInputGuard}. Treats the tool input as a JSON object,
 * walks the whole tree, finds every URL-shaped string at any depth, and
 * validates each through the supplied {@link UrlPolicy}.
 *
 * <h2>What counts as URL-shaped</h2>
 * Any {@code scheme://authority} value, a protocol-relative
 * {@code //authority}, and for {@code http}, {@code https}, {@code ws},
 * {@code wss} and {@code ftp} also the spellings a lenient client accepts:
 * {@code http:/host}, {@code http:\\host}, {@code http:host}, and the same
 * with surrounding whitespace or with a tab or newline inside. A URL behind
 * a {@code url:} or {@code jar:} prefix, which {@code java.net.URL}
 * unwraps, is read as the URL it wraps. A URL-shaped
 * value whose host cannot be read, or reads differently between parsers
 * (a backslash in the authority), is blocked rather than skipped.
 *
 * <h2>Why walk the whole tree</h2>
 * Naïve guards only inspect a top-level {@code "url"} field. Real-world
 * LLM tool schemas nest URLs in surprising places:
 *
 * <ul>
 *   <li>{@code {"request": {"target": "http://…"}}} — well-trained models
 *       generate nested context objects when the schema allows it.</li>
 *   <li>{@code {"urls": ["http://safe.com", "http://169.254.169.254/…"]}} —
 *       attacker hides one bad URL in a list of legitimate ones.</li>
 *   <li>Prompt-injected URLs that the model embeds inside a {@code reason}
 *       or {@code context} field while still passing a legit URL in
 *       {@code url}.</li>
 * </ul>
 *
 * Walking the whole tree means a single bad URL anywhere in the structure
 * trips the guard, not just one at a fixed location.
 *
 * <h2>Failure mode — error string vs. exception</h2>
 * Default is to return a structured JSON error string — the LLM sees it on
 * its next turn and can recover gracefully ("I can't fetch that URL").
 * Set {@code throwOnViolation = true} for CI / test contexts that want a
 * thrown {@link SsrfGuardException} instead.
 *
 * <h2>Embedded URL scanning ({@code scanEmbedded})</h2>
 * By default only strings whose whole (trimmed) value is a URL are
 * collected. A URL buried mid-sentence
 * ("summarize http://169.254.169.254/ please") — the shape a
 * prompt-injected instruction typically takes — is not. Opt in with
 * {@code scanEmbedded = true} to also extract and validate URLs embedded
 * anywhere inside argument strings. Strictly additive: everything the
 * base scanner flags stays flagged. Deliberately aggressive: URL-shaped
 * text inside prose or code snippets is validated against the policy, so
 * non-allowlisted hosts there count as violations.
 */
public final class JsonToolInputGuard implements ToolInputGuard {

    private static final Logger log = LoggerFactory.getLogger(JsonToolInputGuard.class);
    private static final JsonMapper MAPPER = JsonMapper.builder().build();
    // Some tools consume only the first JSON value. Jackson 3 would otherwise
    // treat trailing input as a parse failure and skip checking that value.
    private static final ObjectReader TOOL_INPUT = MAPPER.reader()
            .without(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private final UrlPolicy policy;
    private final boolean throwOnViolation;
    private final boolean scanEmbedded;

    public JsonToolInputGuard(UrlPolicy policy) {
        this(policy, false);
    }

    public JsonToolInputGuard(UrlPolicy policy, boolean throwOnViolation) {
        this(policy, throwOnViolation, false);
    }

    /**
     * @param scanEmbedded when {@code true}, also scan for {@code http(s)://}
     *                     URLs embedded mid-sentence inside argument strings
     *                     (see class javadoc). Default: {@code false}.
     */
    public JsonToolInputGuard(UrlPolicy policy, boolean throwOnViolation, boolean scanEmbedded) {
        this.policy = policy;
        this.throwOnViolation = throwOnViolation;
        this.scanEmbedded = scanEmbedded;
    }

    /**
     * {@inheritDoc}
     *
     * <p>Concrete error-payload shape on rejection:
     *
     * <pre>{@code
     * {
     *   "error": "ssrf_blocked",
     *   "reason": "blocked_private_ip",
     *   "url": "http://169.254.169.254/...",
     *   "message": "DNS resolved to a private/loopback address: /169.254.169.254",
     *   "guidance": "Refuse the request or ask the user for a different URL. ..."
     * }
     * }</pre>
     *
     * <p>The {@code reason} field is the stable
     * {@link kr.devslab.ssrfguard.core.BlockReason#label() BlockReason label}
     * — safe to surface in metrics tags and grep against in log search.
     */
    @Override
    public String checkOrFormatError(String toolInput) {
        if (toolInput == null || toolInput.isBlank()) return null;

        JsonNode root;
        try {
            root = TOOL_INPUT.readTree(toolInput);
        } catch (Exception e) {
            // Not JSON — pass through. Many tools accept plain text or other
            // shapes; the HTTP-client-level guard catches anything that does
            // eventually become a URL.
            log.debug("ssrf-guard: tool input not parseable as JSON, skipping URL scan");
            return null;
        }

        List<String> urls = collectUrlLikeStrings(root, scanEmbedded);
        for (String url : urls) {
            // No scheme filtering here, deliberately. Collection is generous
            // and the POLICY decides — a filter at the collection stage is
            // what let uppercase-scheme URLs skip validation entirely in
            // 3.1.1, and the same shape previously let `file://`, `ftp://`
            // and `gopher://` through untouched. `mailto:` and `urn:` never
            // reach here because collection requires an authority for
            // every scheme but the special ones.
            try {
                URI uri = hasBackslashInAuthority(url) ? null : parseForValidation(url);
                // A URL-shaped value whose host cannot be read is a
                // violation, not something to skip: a more lenient parser
                // in the tool may still find a host in it.
                if (uri == null) throw unreadableAuthority(url);
                policy.validate(uri);
            } catch (SsrfGuardException e) {
                if (throwOnViolation) throw e;
                return formatErrorPayload(e, url);
            }
        }
        return null;
    }

    /**
     * {@code java.net.URI} rejects characters browsers and HTTP clients
     * happily send unencoded ({@code [}, {@code {}, ...). A parse failure
     * must not let the URL skip validation: the policy only judges
     * {@code scheme://authority}, so retry with everything after the
     * authority dropped. Returns {@code null} when even the authority is
     * unparseable, and the caller must then treat the value as blocked.
     * Skipping it is not safe: {@code java.net.URI} failing to read an
     * authority says nothing about what the tool's own parser makes of it.
     */
    private static URI parseForValidation(String url) {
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

    private static List<String> collectUrlLikeStrings(JsonNode node, boolean scanEmbedded) {
        // A set: with scanEmbedded on, a whole-value URL is found twice.
        Set<String> out = new LinkedHashSet<>();
        collectUrlLikeStrings(node, out, scanEmbedded);
        return new ArrayList<>(out);
    }

    private static void collectUrlLikeStrings(JsonNode node, Set<String> out, boolean scanEmbedded) {
        if (node == null) return;
        if (node.isString()) {
            String v = node.stringValue();
            String candidate = urlCandidate(v);
            if (candidate != null) out.add(candidate);
            if (scanEmbedded) collectEmbedded(v, out);
            return;
        }
        if (node.isArray()) {
            for (JsonNode child : node) collectUrlLikeStrings(child, out, scanEmbedded);
            return;
        }
        if (node.isObject()) {
            // Jackson 2.18+ deprecated fields(); .properties() returns a
            // Set<Map.Entry<String,JsonNode>>. Iterate the values directly.
            for (JsonNode child : node.properties().stream()
                    .map(Map.Entry::getValue).toList()) {
                collectUrlLikeStrings(child, out, scanEmbedded);
            }
        }
    }

    // An embedded URL of ANY scheme can start anywhere in the string — even
    // glued to preceding text ("seehttp://evil.example"), which fails closed
    // as an unknown scheme rather than slipping past — and runs to the first
    // whitespace/quote/angle-bracket. Prose punctuation stuck to the tail
    // ("….com/docs.", "(…)") is trimmed afterwards by trimEmbeddedTail.
    //
    // Written by hand, not as the regex "[a-z][a-z0-9+.-]*://[^\s\"'`<>]+"
    // it stands for: that pattern restarts at every character of a long
    // scheme-shaped run and reads to the end of the run each time, so the
    // scan time grew with the square of the argument length. Starting from
    // each "://" and reading the scheme backwards visits a character once.
    private static void collectEmbeddedSchemeUrls(String value, Set<String> out) {
        int from = 0;
        while (true) {
            int separator = value.indexOf("://", from);
            if (separator < 0) return;
            int start = separator;
            while (start > from && isSchemeChar(value.charAt(start - 1))) start--;
            // A scheme begins with a letter: "1http://" is the scheme "http".
            while (start < separator && !isAsciiLetter(value.charAt(start))) start++;
            int end = separator + 3;
            // Read the rest only once a scheme is known to be there, so a
            // run of bare "://" is not read to the end again and again.
            if (start < separator) {
                while (end < value.length() && !endsEmbeddedUrl(value.charAt(end))) end++;
            }
            if (end == separator + 3) {
                from = separator + 1;
                continue;
            }
            String candidate = urlCandidate(trimEmbeddedTail(value.substring(start, end)));
            if (candidate != null) out.add(candidate);
            from = end;
        }
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static boolean isSchemeChar(char c) {
        return isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-';
    }

    private static boolean endsEmbeddedUrl(char c) {
        return c == ' ' || (c >= '\t' && c <= '\r') || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>';
    }

    // The lenient spellings of a special scheme ("http:/host", "http:\\host",
    // "http:host"). Unlike the pattern above this one needs a boundary on the
    // left: without "//" the scheme is all there is to go on, and "ws:" would
    // otherwise match inside "rows:5" or "news:today".
    private static final Pattern EMBEDDED_SPECIAL_SCHEME_URL = Pattern.compile(
            "(?<![a-z0-9+.-])(?:https?|wss?|ftp):[/\\\\]*[^\\s\"'`<>/\\\\][^\\s\"'`<>]*",
            Pattern.CASE_INSENSITIVE);

    // Embedded protocol-relative `//authority`, only at the start of the
    // string or after whitespace/quote/bracket — so the `//` inside
    // `scheme://` or a URL path never matches — with the same
    // host-looking authority requirement as the whole-string variant. The
    // bracketed form is bounded: nothing else stops it before the next "]",
    // and a run of "//[" without one would be read to the end every time.
    // No address literal comes near the bound.
    private static final Pattern EMBEDDED_PROTOCOL_RELATIVE = Pattern.compile(
            "(?<=^|[\\s\"'`<(\\[{])//(?:\\[[^\\s\\]]{1,255}\\]|[^\\s/?#\"'`<>]*[.:][^\\s/?#\"'`<>]*|localhost)(?:[/?#][^\\s\"'`<>]*)?",
            Pattern.CASE_INSENSITIVE);

    // Runs on the value as written. Tab and newline are not removed first, as
    // they are for a whole-value URL: in prose they separate words and lines,
    // and deleting them would glue unrelated text into URLs.
    private static void collectEmbedded(String value, Set<String> out) {
        collectEmbeddedSchemeUrls(value, out);
        Matcher special = EMBEDDED_SPECIAL_SCHEME_URL.matcher(value);
        while (special.find()) {
            String candidate = urlCandidate(trimEmbeddedTail(special.group()));
            if (candidate != null) out.add(candidate);
        }
        Matcher rel = EMBEDDED_PROTOCOL_RELATIVE.matcher(value);
        while (rel.find()) {
            out.add("https:" + trimEmbeddedTail(rel.group()));
        }
    }

    private static final String TRAILING_PROSE_PUNCTUATION = ".,;:!?'\"`";

    // "see https://evil.example/x)." — the sentence's punctuation is not
    // part of the URL. Closing brackets are only trimmed when unbalanced, so
    // "https://en.example.org/wiki/Foo_(bar)" survives intact. Host-level
    // policy decisions are unaffected either way — only the path can lose
    // characters here.
    private static String trimEmbeddedTail(String candidate) {
        int end = candidate.length();
        // Counted once and kept up to date: recounting for every trailing
        // bracket made a long run of them quadratic.
        int[] brackets = null;
        while (end > 0) {
            char last = candidate.charAt(end - 1);
            if (TRAILING_PROSE_PUNCTUATION.indexOf(last) >= 0) {
                end--;
                continue;
            }
            int closer = CLOSING_BRACKETS.indexOf(last);
            if (closer < 0) break;
            if (brackets == null) brackets = countBrackets(candidate, end);
            if (brackets[closer] >= brackets[closer + CLOSING_BRACKETS.length()]) break;
            brackets[closer + CLOSING_BRACKETS.length()]--;
            end--;
        }
        return end == candidate.length() ? candidate : candidate.substring(0, end);
    }

    private static final String OPENING_BRACKETS = "([{";
    private static final String CLOSING_BRACKETS = ")]}";

    // Openers in the first three slots, their closers in the next three.
    private static int[] countBrackets(String value, int end) {
        int[] counts = new int[OPENING_BRACKETS.length() + CLOSING_BRACKETS.length()];
        for (int i = 0; i < end; i++) {
            char c = value.charAt(i);
            int opener = OPENING_BRACKETS.indexOf(c);
            if (opener >= 0) {
                counts[opener]++;
                continue;
            }
            int closer = CLOSING_BRACKETS.indexOf(c);
            if (closer >= 0) counts[closer + CLOSING_BRACKETS.length()]++;
        }
        return counts;
    }

    /**
     * Index of the colon that ends a scheme starting at {@code from}, or
     * {@code -1} when no scheme starts there. What comes after the colon
     * decides whether the value is a candidate; see {@link #urlCandidate}.
     * Case-insensitive: URI schemes are case-insensitive per RFC 3986 section 3.1,
     * and a case-sensitive test here is what let uppercase-scheme URLs
     * bypass the policy before 3.1.1.
     */
    private static int schemeEnd(String value, int from) {
        if (from >= value.length() || !isAsciiLetter(value.charAt(from))) return -1;
        int i = from + 1;
        while (i < value.length() && isSchemeChar(value.charAt(i))) i++;
        return i < value.length() && value.charAt(i) == ':' ? i : -1;
    }

    /**
     * The schemes the WHATWG URL Standard calls special, minus {@code file}.
     * For these a client built on that parser does not need the two slashes:
     * {@code http:/host}, {@code http:\\host} and {@code http:host} all
     * reach {@code host}.
     */
    private static final Set<String> SPECIAL_SCHEMES = Set.of("http", "https", "ws", "wss", "ftp");

    /**
     * Prefixes that wrap another URL. {@code java.net.URL} drops a leading
     * {@code url:} and fetches what follows, and its {@code jar:} handler
     * downloads the archive named between the prefix and {@code !/}. A tool
     * that hands its argument to {@code new URL(...)} therefore reaches the
     * inner host, so the inner URL is the candidate.
     */
    private static final Set<String> WRAPPER_SCHEMES = Set.of("url", "jar");

    /**
     * Protocol-relative {@code //authority} — collected only when the
     * authority looks like a host (contains a dot or a colon, or is
     * {@code localhost}), so a bare {@code // comment} stays ignored.
     */
    private static final Pattern PROTOCOL_RELATIVE = Pattern.compile(
            "^//(?:\\[[^\\]]+\\]|[^\\s/?#]*[.:][^\\s/?#]*|localhost)(?:[/?#]|$)",
            Pattern.CASE_INSENSITIVE);

    /**
     * Decide whether a string value is a URL some HTTP client would fetch
     * and, when it is, return it in the one spelling the rest of this class
     * parses: {@code scheme://authority…}. Returns {@code null} for a value
     * that is not URL-shaped.
     *
     * <p>The reading is the lenient one, because the tool behind the guard
     * may use a lenient parser and the guard must not be the stricter of the
     * two. Following the WHATWG URL Standard: leading and trailing control
     * characters and whitespace are dropped, tab and newline are removed
     * wherever they appear, and for a special scheme any run of slashes and
     * backslashes after the colon stands for {@code //}. So
     * {@code "ht\ntp:\\/169.254.169.254/"} is the candidate
     * {@code http://169.254.169.254/}.
     *
     * <p>A {@code url:} or {@code jar:} prefix is unwrapped, any number of
     * times, and the URL behind it is judged by these same rules:
     * {@code jar:url:http:/169.254.169.254/x.jar!/} is the candidate
     * {@code http://169.254.169.254/x.jar!/}.
     *
     * <p>Other schemes are candidates only with an authority ({@code ://}),
     * which keeps {@code mailto:}, {@code urn:} and {@code data:} out: they
     * are not fetch surfaces.
     */
    private static String urlCandidate(String raw) {
        if (raw == null) return null;
        String value = stripEdges(raw);
        if (value.indexOf('\t') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            value = value.replace("\t", "").replace("\n", "").replace("\r", "");
        }
        // A loop over an offset, not recursion on a substring: the number of
        // prefixes is whatever the model wrote.
        int from = 0;
        while (true) {
            int colon = schemeEnd(value, from);
            if (colon < 0) {
                String rest = value.substring(from);
                // Validate the authority as if the URL resolves to https.
                return PROTOCOL_RELATIVE.matcher(rest).find() ? "https:" + rest : null;
            }
            String name = value.substring(from, colon);
            String lower = name.toLowerCase(Locale.ROOT);
            int rest = colon + 1;
            if (SPECIAL_SCHEMES.contains(lower)) return specialSchemeCandidate(name, value, rest);
            // With an authority of its own the value is a candidate as
            // written, wrapper scheme or not, and the policy refuses the
            // scheme.
            if (value.startsWith("//", rest)) return value.substring(from);
            if (!WRAPPER_SCHEMES.contains(lower)) return null;
            from = rest;
            while (from < value.length() && isEdgeNoise(value.charAt(from))) from++;
        }
    }

    private static String specialSchemeCandidate(String name, String value, int rest) {
        int start = rest;
        while (start < value.length() && (value.charAt(start) == '/' || value.charAt(start) == '\\')) {
            start++;
        }
        // "http:" or "https://" by itself names nothing.
        if (start == value.length()) return null;
        if (start == rest && namesNoHost(value, start)) return null;
        return name + "://" + value.substring(start);
    }

    /**
     * {@code "HTTP: The Definitive Guide"}: a special scheme, a colon, a
     * space. A lenient parser reads what follows as the authority, and a
     * space is not allowed in a host, so such a value cannot be fetched and
     * is left alone as prose. Two things keep that true and are checked
     * here, matching the JS sibling:
     * <ul>
     *   <li>an {@code @} in the authority turns everything before it into
     *       userinfo, where a space is allowed: {@code "http: x@host/"}
     *       reaches {@code host};</li>
     *   <li>only U+0020 counts. Other blanks may be dropped or mapped away
     *       by a client's host processing, leaving a valid host behind.</li>
     * </ul>
     */
    private static boolean namesNoHost(String value, int start) {
        if (value.charAt(start) != ' ') return false;
        for (int i = start; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '@') return false;
            if (c == '/' || c == '\\' || c == '?' || c == '#') break;
        }
        return true;
    }

    // Wider than String.trim(): WHATWG strips C0 controls and space, and the
    // JS sibling's trim() also strips Unicode whitespace and the BOM. Taking
    // the union keeps a leading U+00A0 or U+3000 from hiding a URL.
    private static String stripEdges(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && isEdgeNoise(value.charAt(start))) start++;
        while (end > start && isEdgeNoise(value.charAt(end - 1))) end--;
        return value.substring(start, end);
    }

    private static boolean isEdgeNoise(char c) {
        return c <= ' ' || c == '\uFEFF' || Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    /**
     * A backslash before the end of the authority. The WHATWG parser ends
     * the authority there, so {@code http://169.254.169.254\@api.example.com/}
     * goes to the metadata address; a parser that does not treat backslash
     * as a slash reads {@code api.example.com} with userinfo in front. The
     * guard cannot know which parser the tool uses, and validating one
     * reading while the other is fetched is the bypass, so this is refused.
     */
    private static boolean hasBackslashInAuthority(String candidate) {
        int start = candidate.indexOf("://") + 3;
        for (int i = start; i < candidate.length(); i++) {
            char c = candidate.charAt(i);
            if (c == '\\') return true;
            if (c == '/' || c == '?' || c == '#') return false;
        }
        return false;
    }

    private SsrfGuardException unreadableAuthority(String candidate) {
        int schemeEnd = candidate.indexOf(':');
        String scheme = schemeEnd > 0 ? candidate.substring(0, schemeEnd).toLowerCase(Locale.ROOT) : null;
        policy.metrics().recordBlocked(BlockReason.BLOCKED_HOST, scheme, null);
        log.warn("ssrf-guard: blocked tool input — URL host could not be determined (reason={}, scheme={})",
                BlockReason.BLOCKED_HOST.label(), scheme);
        return new SsrfGuardException(BlockReason.BLOCKED_HOST, scheme, null,
                "URL host could not be determined unambiguously");
    }

    private String formatErrorPayload(SsrfGuardException e, String url) {
        try {
            // Typed record instead of Map.of(...) — see SsrfBlockPayload
            // javadoc for the GraalVM / wire-stability rationale.
            return MAPPER.writeValueAsString(
                    SsrfBlockPayload.of(e.reason().label(), url, e.getMessage()));
        } catch (Exception jsonErr) {
            // Fallback — minimal hand-rolled JSON. We control all the field
            // values here so this stays safe to concatenate.
            return "{\"error\":\"ssrf_blocked\",\"reason\":\"" + e.reason().label() + "\"}";
        }
    }

    public UrlPolicy policy() {
        return policy;
    }

    public boolean throwOnViolation() {
        return throwOnViolation;
    }

    public boolean scanEmbedded() {
        return scanEmbedded;
    }
}
