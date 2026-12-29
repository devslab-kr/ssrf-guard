package kr.devslab.ssrfguard.springai;

import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardProperties;
import kr.devslab.ssrfguard.core.UrlPolicy;
import kr.devslab.ssrfguard.llm.JsonToolInputGuard;
import kr.devslab.ssrfguard.llm.ToolInputGuard;
import org.springframework.ai.tool.ToolCallback;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Auto-configuration that wires the SSRF defenses into Spring AI tool calls.
 *
 * <p>Activated when:
 * <ul>
 *   <li>{@link ToolCallback} is on the classpath (i.e. consumer pulls in
 *       Spring AI 2.1).</li>
 *   <li>{@code ssrf.guard.enabled=true} (default).</li>
 *   <li>{@code ssrf.guard.springai.wrap-tool-callbacks=true} (default true) —
 *       set false to opt out of automatic bean-post-processor wrapping
 *       while still allowing manual use of {@link SsrfGuardedToolCallbacks}.</li>
 * </ul>
 *
 * <p>The {@link BeanPostProcessor} below wraps every {@code ToolCallback}
 * bean Spring registers, so a consumer's hand-rolled {@code @Bean ToolCallback}
 * gets the URL policy applied without any wiring code. Manual wraps via
 * {@link SsrfGuardedToolCallbacks#wrap} are idempotent so users can do both.
 *
 * <p><b>Only {@code ToolCallback} beans are wrapped.</b> A post-processor
 * sees beans, and these registration styles never produce a
 * {@code ToolCallback} bean, so they need a manual wrap:
 * <ul>
 *   <li>a {@code ToolCallbackProvider} bean (including
 *       {@code MethodToolCallbackProvider} and the MCP client providers):
 *       wrap what {@code getToolCallbacks()} returns with
 *       {@link SsrfGuardedToolCallbacks#wrap};</li>
 *   <li>{@code @Tool} methods handed to {@code ChatClient} with
 *       {@code .tools(object)}: build the callbacks with
 *       {@code ToolCallbacks.from(object)}, wrap them, and pass them with
 *       {@code .toolCallbacks(...)};</li>
 *   <li>callbacks created inline and passed straight to
 *       {@code .toolCallbacks(...)} or to chat options.</li>
 * </ul>
 * The HTTP-client modules still apply to whatever those tools fetch.
 *
 * <p>Metrics: Micrometer-backed when {@code micrometer-core} is on the
 * classpath ({@link MetricsConfiguration}); no-op otherwise. The outer
 * class never references Micrometer types, so consumers without
 * Micrometer boot cleanly.
 */
@AutoConfiguration
@ConditionalOnClass(ToolCallback.class)
@EnableConfigurationProperties(SsrfGuardProperties.class)
@ConditionalOnProperty(prefix = "ssrf.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SsrfGuardSpringAiAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(SsrfGuardMetrics.class)
    SsrfGuardMetrics ssrfGuardMetricsSpringAi() {
        return NoOpSsrfGuardMetrics.INSTANCE;
    }

    @Bean
    @ConditionalOnMissingBean
    UrlPolicy ssrfUrlPolicySpringAi(SsrfGuardProperties props,
                                    ObjectProvider<HostPolicy> hostPolicy,
                                    SsrfGuardMetrics metrics) {
        HostPolicy hp = hostPolicy.getIfAvailable(
                () -> new HostPolicy(props.getExactHosts(), props.getSuffixes()));
        return new UrlPolicy(
                props.getAllowedSchemes(),
                props.getAllowedPorts(),
                hp,
                props.isRejectIpLiteralHosts(),
                props.isRejectUserInfo(),
                metrics
        );
    }

    /**
     * BeanPostProcessor that wraps every {@link ToolCallback} bean with
     * {@link SsrfGuardedToolCallback}. Idempotent — already-wrapped callbacks
     * pass through.
     */
    @Bean
    @ConditionalOnProperty(prefix = "ssrf.guard.springai", name = "wrap-tool-callbacks",
            havingValue = "true", matchIfMissing = true)
    static BeanPostProcessor ssrfGuardToolCallbackBeanPostProcessor(ObjectProvider<UrlPolicy> policy,
                                                                    ObjectProvider<SsrfGuardProperties> props) {
        // Static, and handed providers instead of the beans. Spring creates
        // post-processors before ordinary beans, and everything a
        // post-processor depends on is created with it: taking UrlPolicy
        // here pulled the metrics bean, the MeterRegistry and this
        // configuration class into that early phase, where the
        // post-processors registered after this one never see them.
        return new BeanPostProcessor() {
            private volatile ToolInputGuard guard;

            @Override
            public Object postProcessAfterInitialization(Object bean, String beanName) {
                if (bean instanceof ToolCallback cb && !(bean instanceof SsrfGuardedToolCallback)) {
                    return new SsrfGuardedToolCallback(cb, guard());
                }
                return bean;
            }

            // Resolved on the first tool bean, by which time the policy can
            // be created like any other bean. A race builds two equivalent
            // guards at worst.
            private ToolInputGuard guard() {
                ToolInputGuard g = guard;
                if (g == null) {
                    // ssrf.guard.llm.scan-embedded=true additionally validates
                    // URLs buried mid-sentence inside tool-input strings.
                    g = new JsonToolInputGuard(policy.getObject(), false,
                            props.getObject().getLlm().isScanEmbedded());
                    guard = g;
                }
                return g;
            }
        };
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
    static class MetricsConfiguration {

        @Bean
        @ConditionalOnMissingBean(SsrfGuardMetrics.class)
        SsrfGuardMetrics micrometerSsrfGuardMetricsSpringAi(
                ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterRegistry) {
            var reg = meterRegistry.getIfAvailable();
            return reg == null
                    ? NoOpSsrfGuardMetrics.INSTANCE
                    : new kr.devslab.ssrfguard.core.MicrometerSsrfGuardMetrics(reg);
        }
    }
}
