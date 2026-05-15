package com.euicc.simulator.pki;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Configuration;

import jakarta.annotation.PostConstruct;
import java.security.Security;

/**
 * BouncyCastle Security Provider 등록 설정 클래스.
 *
 * <h3>왜 BouncyCastle이 필요한가?</h3>
 * <p>SGP.22 스펙은 다음 암호화 기능을 요구하는데, JDK 기본 Provider(SunEC, SunJCE)만으로는
 * 전부 충족할 수 없다:</p>
 * <ul>
 *   <li><b>ECDSA P-256</b> : eUICC 서명 생성/검증 → JDK 지원하나 BC가 더 유연</li>
 *   <li><b>ECIES</b> : BPP(Bound Profile Package) 암호화 →
 *       <b>JDK 기본 Provider 미지원</b>, BC 필수</li>
 *   <li><b>X.509 인증서 생성</b> : CI/EUM/eUICC 인증서 발급 →
 *       JDK CertificateFactory는 파싱만 지원, 생성은 BC 전용 API 사용</li>
 *   <li><b>SHA-256withECDSA</b> : 서명 알고리즘 → JDK 지원하나 BC로 일원화</li>
 * </ul>
 *
 * <h3>등록 방식</h3>
 * <p>{@code @PostConstruct}를 사용해 Spring Bean 초기화 직후, 다른 Bean이 암호화 연산을
 * 수행하기 전에 반드시 Provider가 등록되도록 보장한다.</p>
 *
 * <h3>중복 등록 방지</h3>
 * <p>테스트 환경에서 Spring Context가 여러 번 생성될 수 있으므로,
 * {@code Security.getProvider("BC")} 로 먼저 확인 후 없을 때만 등록한다.</p>
 */
@Configuration
public class BouncyCastleConfig {

    private static final Logger log = LoggerFactory.getLogger(BouncyCastleConfig.class);

    /**
     * BouncyCastle Provider를 JVM Security 레이어에 등록한다.
     *
     * <p>{@code Security.insertProviderAt(provider, 1)} 대신 {@code addProvider}를
     * 사용하는 이유: 우선순위 1번(최상위)으로 등록하면 JDK 기본 알고리즘까지
     * BC로 오버라이드되어 예상치 못한 동작이 생길 수 있다.
     * {@code addProvider}는 기존 Provider 목록 맨 뒤에 추가하므로,
     * JDK가 처리 못하는 알고리즘(ECIES 등)만 BC로 위임된다.</p>
     */
    @PostConstruct
    public void registerBouncyCastleProvider() {
        // 이미 등록된 경우 스킵 (테스트에서 Context 재생성 시 중복 방지)
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) != null) {
            log.debug("BouncyCastle Provider already registered, skipping. provider={}",
                    BouncyCastleProvider.PROVIDER_NAME);
            return;
        }

        // JVM Security 레이어에 BC Provider 추가
        // PROVIDER_NAME = "BC"
        int position = Security.addProvider(new BouncyCastleProvider());

        log.info("BouncyCastle Provider registered. provider={}, position={}",
                BouncyCastleProvider.PROVIDER_NAME, position);
    }
}
