package kr.devslab.ssrfguard.langchain4j;

import dev.langchain4j.service.tool.ToolExecutor;
import kr.devslab.ssrfguard.core.HostPolicy;
import kr.devslab.ssrfguard.core.NoOpSsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardProperties;
import kr.devslab.ssrfguard.core.UrlPolicy;
import kr.devslab.ssrfguard.llm.JsonToolInputGuard;
import kr.devslab.ssrfguard.llm.ToolInputGuard;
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
 * Auto-configuration that wires the SSRF defenses into LangChain4j tool
 * execution.
 *
 * <p>Activated when:
 * <ul>
 *   <li>{@link ToolExecutor} is on the classpath (i.e. consumer pulls in
 *       LangChain4j 1.x).</li>
 *   <li>{@code ssrf.guard.enabled=true} (default).</li>
 *   <li>{@code ssrf.guard.langchain4j.wrap-tool-executors=true} (default
 *       true) — set false to opt out of automatic wrapping while still
 *       allowing manual use of {@link SsrfGuardedToolExecutors}.</li>
 * </ul>
 *
 * <p>The {@link BeanPostProcessor} below wraps every {@link ToolExecutor}
 * bean Spring registers. A consumer's hand-rolled {@code @Bean ToolExecutor}
 * gets the URL policy applied without any wiring code.
 *
 * <p><b>Only {@code ToolExecutor} beans are wrapped.</b> A class with
 * {@code @Tool} methods registered as a bean is <em>not</em>: it does not
 * implement {@code ToolExecutor}, and {@code AiServices} (also through
 * {@code .tools(object)} and the {@code @AiService} starter) builds the
 * executors for those methods internally, where no post-processor sees
 * them. For that style, register the tools as a
 * {@code Map<ToolSpecification, ToolExecutor>} wrapped with
 * {@link SsrfGuardedToolExecutors#wrap} and pass the map to
 * {@code AiServices.builder(...).tools(map)}, or validate inside the tool
 * method. The HTTP-client modules still apply to whatever the tool fetches.
 *
 * <p>Mirrors {@code SsrfGuardSpringAiAutoConfiguration} — same model,
 * different framework. Both share the same {@link UrlPolicy} bean shape
 * so a Spring AI app and a LangChain4j app configured against the same
 * `ssrf.guard.*` properties block identical attacks.
 */
@AutoConfiguration
@ConditionalOnClass(ToolExecutor.class)
@EnableConfigurationProperties(SsrfGuardProperties.class)
@ConditionalOnProperty(prefix = "ssrf.guard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SsrfGuardLangchain4jAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(SsrfGuardMetrics.class)
    SsrfGuardMetrics ssrfGuardMetricsLangchain4j() {
        return NoOpSsrfGuardMetrics.INSTANCE;
    }

    @Bean
    @ConditionalOnMissingBean
    UrlPolicy ssrfUrlPolicyLangchain4j(SsrfGuardProperties props,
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
     * Wraps every {@link ToolExecutor} bean with {@link SsrfGuardedToolExecutor}.
     * Idempotent — already-wrapped executors pass through.
     */
    @Bean
    @ConditionalOnProperty(prefix = "ssrf.guard.langchain4j", name = "wrap-tool-executors",
            havingValue = "true", matchIfMissing = true)
    static BeanPostProcessor ssrfGuardToolExecutorBeanPostProcessor(ObjectProvider<UrlPolicy> policy,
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
                if (bean instanceof ToolExecutor exec && !(bean instanceof SsrfGuardedToolExecutor)) {
                    return new SsrfGuardedToolExecutor(exec, guard());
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
        SsrfGuardMetrics micrometerSsrfGuardMetricsLangchain4j(
                ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterRegistry) {
            var reg = meterRegistry.getIfAvailable();
            return reg == null
                    ? NoOpSsrfGuardMetrics.INSTANCE
                    : new kr.devslab.ssrfguard.core.MicrometerSsrfGuardMetrics(reg);
        }
    }
}
