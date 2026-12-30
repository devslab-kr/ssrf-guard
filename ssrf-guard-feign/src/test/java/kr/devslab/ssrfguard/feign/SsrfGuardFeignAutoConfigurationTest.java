package kr.devslab.ssrfguard.feign;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class SsrfGuardFeignAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SsrfGuardFeignAutoConfiguration.class))
            .withPropertyValues("ssrf.guard.exact-hosts=api.example.com");

    @Test
    void interceptor_checks_private_networks_by_default() {
        runner.run(ctx -> assertThat(ctx.getBean(SsrfGuardFeignRequestInterceptor.class).blockPrivateNetworks())
                .isTrue());
    }

    @Test
    void interceptor_follows_the_shared_block_private_networks_switch() {
        runner.withPropertyValues("ssrf.guard.block-private-networks=false")
                .run(ctx -> assertThat(ctx.getBean(SsrfGuardFeignRequestInterceptor.class).blockPrivateNetworks())
                        .isFalse());
    }

    @Test
    void feign_preflight_check_can_be_turned_off_alone() {
        runner.withPropertyValues("ssrf.guard.feign.preflight-dns-check=false")
                .run(ctx -> assertThat(ctx.getBean(SsrfGuardFeignRequestInterceptor.class).blockPrivateNetworks())
                        .isFalse());
    }
}
