package kr.devslab.ssrfguard.springai;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import kr.devslab.ssrfguard.core.SsrfGuardMetrics;
import kr.devslab.ssrfguard.core.SsrfGuardProperties;
import kr.devslab.ssrfguard.core.UrlPolicy;
import org.junit.jupiter.api.Test;
import org.springframework.ai.tool.ToolCallback;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;

class SsrfGuardSpringAiAutoConfigurationTest {

    /**
     * Stands in for any other post-processor in the application: metrics
     * binders, AOP proxies, observation handlers. It records the beans it
     * was given a chance to process.
     */
    static final class RecordingPostProcessor implements BeanPostProcessor {
        final Set<String> seen = ConcurrentHashMap.newKeySet();

        @Override
        public Object postProcessAfterInitialization(Object bean, String beanName) {
            seen.add(beanName);
            return bean;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class App {

        @Bean
        static RecordingPostProcessor recordingPostProcessor() {
            return new RecordingPostProcessor();
        }

        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }

        @Bean
        ToolCallback fetchUrlTool() {
            return new SsrfGuardedToolCallbackTest.FakeFetchUrlTool();
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SsrfGuardSpringAiAutoConfiguration.class))
            .withUserConfiguration(App.class)
            .withPropertyValues("ssrf.guard.exact-hosts=api.example.com");

    @Test
    void registering_the_post_processor_does_not_create_the_policy_beans_early() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            // Beans a post-processor depends on are created before the other
            // post-processors exist, and then never pass through them.
            Set<String> seen = ctx.getBean(RecordingPostProcessor.class).seen;
            assertThat(seen).contains("meterRegistry");
            assertThat(seen).anyMatch(name -> ctx.getType(name) != null
                    && UrlPolicy.class.isAssignableFrom(ctx.getType(name)));
            assertThat(seen).anyMatch(name -> ctx.getType(name) != null
                    && SsrfGuardMetrics.class.isAssignableFrom(ctx.getType(name)));
            assertThat(seen).anyMatch(name -> ctx.getType(name) != null
                    && SsrfGuardProperties.class.isAssignableFrom(ctx.getType(name)));
        });
    }

    @Test
    void tool_callback_beans_are_still_wrapped_and_enforce_the_policy() {
        runner.run(ctx -> {
            ToolCallback tool = ctx.getBean(ToolCallback.class);
            assertThat(tool).isInstanceOf(SsrfGuardedToolCallback.class);
            assertThat(tool.call("{\"url\":\"http://169.254.169.254/latest/meta-data/\"}"))
                    .contains("ssrf_blocked");
            assertThat(tool.call("{\"url\":\"https://api.example.com/page\"}")).isEqualTo("OK fetched");
            // The metrics bean is the Micrometer one, bound to the application's registry.
            assertThat(ctx.getBean(MeterRegistry.class).find("ssrf_guard_blocked_total").counters())
                    .isNotEmpty();
        });
    }

    @Test
    void scan_embedded_property_reaches_the_lazily_built_guard() {
        runner.withPropertyValues("ssrf.guard.llm.scan-embedded=true").run(ctx -> {
            ToolCallback tool = ctx.getBean(ToolCallback.class);
            assertThat(tool.call("{\"q\":\"please summarise http://evil.example/x now\"}"))
                    .contains("ssrf_blocked");
        });
    }

    @Test
    void wrapping_can_be_turned_off() {
        runner.withPropertyValues("ssrf.guard.springai.wrap-tool-callbacks=false").run(ctx ->
                assertThat(ctx.getBean(ToolCallback.class)).isNotInstanceOf(SsrfGuardedToolCallback.class));
    }
}
