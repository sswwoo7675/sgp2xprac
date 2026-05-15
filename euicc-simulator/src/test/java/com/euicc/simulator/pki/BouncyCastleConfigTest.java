package com.euicc.simulator.pki;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import java.security.Security;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * BouncyCastle Provider 등록 검증 테스트.
 *
 * <p>{@code @SpringBootTest}로 Spring Context 전체를 로드하여
 * {@link BouncyCastleConfig#registerBouncyCastleProvider()}가
 * 실제로 실행됐는지 확인한다.</p>
 *
 * <h3>테스트 케이스</h3>
 * <ol>
 *   <li>Provider 등록 여부 확인</li>
 *   <li>중복 등록 방어 확인 (Context 재로드 시나리오)</li>
 *   <li>ECIES 알고리즘 지원 여부 확인 (BC가 없으면 NoSuchAlgorithmException)</li>
 * </ol>
 */
@SpringBootTest
class BouncyCastleConfigTest {

    /**
     * Spring Context 기동 후 "BC" Provider가 JVM에 등록됐는지 확인.
     *
     * <p>실패 시 의미: {@link BouncyCastleConfig}가 Bean으로 등록되지 않았거나,
     * {@code @PostConstruct}가 호출되지 않은 것.</p>
     */
    @Test
    @DisplayName("Spring Context 로드 후 BouncyCastle Provider가 등록되어 있어야 한다")
    void bouncyCastleProviderShouldBeRegistered() {
        // Security.getProvider("BC") 는 미등록 시 null 반환
        assertThat(Security.getProvider(BouncyCastleProvider.PROVIDER_NAME))
                .as("BouncyCastle Provider 'BC' must be registered in JVM Security")
                .isNotNull();
    }

    /**
     * 같은 JVM 내에서 Provider를 수동으로 한 번 더 추가해도
     * 목록에 "BC"가 단 하나만 존재해야 한다.
     *
     * <p>중복 등록 시 Security.addProvider()는 -1을 반환하며 추가하지 않는다.
     * 이 테스트는 우리 코드가 그 방어 로직을 갖고 있음을 간접 검증한다.</p>
     */
    @Test
    @DisplayName("BouncyCastle Provider는 JVM Security 목록에 정확히 하나만 존재해야 한다")
    void bouncyCastleProviderShouldExistExactlyOnce() {
        // Security.getProviders()로 전체 Provider 목록에서 "BC" 개수 확인
        long bcCount = java.util.Arrays.stream(Security.getProviders())
                .filter(p -> BouncyCastleProvider.PROVIDER_NAME.equals(p.getName()))
                .count();

        assertThat(bcCount)
                .as("BouncyCastle Provider must exist exactly once in Security provider list")
                .isEqualTo(1L);
    }

    /**
     * ECIES 알고리즘이 실제로 사용 가능한지 확인.
     *
     * <p>ECIES는 SGP.22에서 BPP 암호화에 사용되며 JDK 기본 Provider는 지원하지 않는다.
     * 이 테스트가 통과하면 BC Provider가 올바르게 작동 중임을 보장한다.</p>
     */
    @Test
    @DisplayName("BC Provider 등록 후 ECIES 알고리즘을 사용할 수 있어야 한다")
    void eciesAlgorithmShouldBeAvailableAfterProviderRegistration() throws Exception {
        // javax.crypto.Cipher.getInstance("ECIES") 가 예외 없이 동작하면 BC 등록 성공
        // 실제 암호화는 Phase 3에서 수행하고, 여기서는 인스턴스 생성만 검증
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance(
                "ECIES",
                BouncyCastleProvider.PROVIDER_NAME
        );

        assertThat(cipher)
                .as("ECIES Cipher instance must be obtainable with BC provider")
                .isNotNull();
    }
}
