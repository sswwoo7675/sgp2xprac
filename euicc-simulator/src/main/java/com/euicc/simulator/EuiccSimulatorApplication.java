package com.euicc.simulator;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * eUICC Simulator 애플리케이션 진입점.
 *
 * <p>이 애플리케이션은 SGP.22 v2.5 스펙에 정의된 eUICC 의 동작을 소프트웨어로
 * 시뮬레이션한다. 실제 물리 칩 없이 SM-DP+ 와 LPA 가 연동 테스트를 수행할 수 있도록
 * ES10a / ES10b / ES10c 인터페이스를 HTTP REST 로 노출한다.
 *
 * <p>기동 시 자동으로 수행되는 초기화:
 * <ul>
 *   <li>BouncyCastle Provider 등록 ({@link com.euicc.simulator.pki.BouncyCastleConfig})</li>
 *   <li>CI → EUM → eUICC 인증서 체인 생성 ({@link com.euicc.simulator.pki.PkiFactory})</li>
 * </ul>
 */
@SpringBootApplication
public class EuiccSimulatorApplication {

    public static void main(String[] args) {
        SpringApplication.run(EuiccSimulatorApplication.class, args);
    }
}
