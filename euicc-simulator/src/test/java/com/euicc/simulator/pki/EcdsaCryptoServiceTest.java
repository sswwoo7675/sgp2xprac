package com.euicc.simulator.pki;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;

import static org.assertj.core.api.Assertions.*;

/**
 * {@link EcdsaCryptoService} 단위 테스트.
 *
 * <h3>테스트 구성</h3>
 * <ul>
 *   <li>GenerateKeyPair  : P-256 키쌍 생성 검증</li>
 *   <li>Sign             : ECDSA 서명 생성 검증</li>
 *   <li>Verify           : 서명 검증 (정상/변조/다른키) 검증</li>
 *   <li>SubjectKeyId     : SKI 추출 검증</li>
 *   <li>NullSafety       : null 입력 방어 검증</li>
 * </ul>
 */
@SpringBootTest
class EcdsaCryptoServiceTest {

    // Spring Context 에서 EcdsaCryptoService Bean 주입
    // BouncyCastleConfig 도 함께 로드되어 BC Provider 가 등록된 상태
    @Autowired
    private EcdsaCryptoService cryptoService;

    // 테스트 전체에서 공유할 키쌍 (각 테스트마다 새로 생성)
    private KeyPair keyPair;

    // 공통 테스트 데이터
    private static final byte[] SAMPLE_DATA = "SGP.22 eUICC Simulator Test".getBytes();

    @BeforeEach
    void setUp() {
        // 각 테스트마다 새 키쌍을 생성해 테스트 간 간섭 방지
        keyPair = cryptoService.generateKeyPair();
    }

    // ══════════════════════════════════════════════════════════════
    // 1. 키쌍 생성 테스트
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("generateKeyPair() — P-256 키쌍 생성")
    class GenerateKeyPairTests {

        @Test
        @DisplayName("키쌍이 null 이 아니어야 한다")
        void keyPairShouldNotBeNull() {
            assertThat(keyPair).isNotNull();
            assertThat(keyPair.getPrivate()).isNotNull();
            assertThat(keyPair.getPublic()).isNotNull();
        }

        @Test
        @DisplayName("공개키 알고리즘이 EC 여야 한다")
        void publicKeyShouldBeEc() {
            // SGP.22 섹션 2.6.5: EC 키만 사용
            assertThat(keyPair.getPublic().getAlgorithm()).isEqualTo("EC");
            assertThat(keyPair.getPrivate().getAlgorithm()).isEqualTo("EC");
        }

        @Test
        @DisplayName("공개키 곡선이 P-256 (secp256r1) 이어야 한다")
        void publicKeyCurveShouldBeP256() {
            // ECPublicKey 로 캐스팅해 파라미터 확인
            assertThat(keyPair.getPublic()).isInstanceOf(ECPublicKey.class);

            ECPublicKey ecPublicKey = (ECPublicKey) keyPair.getPublic();
            // P-256 의 필드 크기는 256비트 → 키 파라미터 필드 비트 수로 확인
            int fieldBitSize = ecPublicKey.getParams().getCurve().getField().getFieldSize();
            assertThat(fieldBitSize)
                    .as("P-256 field size must be 256 bits")
                    .isEqualTo(256);
        }

        @Test
        @DisplayName("호출마다 서로 다른 키쌍을 생성해야 한다")
        void eachCallShouldGenerateDifferentKeyPair() {
            KeyPair anotherKeyPair = cryptoService.generateKeyPair();

            // 인코딩된 바이트 비교로 키 동일성 확인
            assertThat(keyPair.getPublic().getEncoded())
                    .as("Two generated key pairs must be different")
                    .isNotEqualTo(anotherKeyPair.getPublic().getEncoded());
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 2. 서명 생성 테스트
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("sign() — ECDSA 서명 생성")
    class SignTests {

        @Test
        @DisplayName("서명 결과가 null 이 아니고 비어있지 않아야 한다")
        void signatureShouldNotBeNullOrEmpty() {
            byte[] signature = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            assertThat(signature).isNotNull().isNotEmpty();
        }

        @Test
        @DisplayName("P-256 DER 인코딩 서명의 길이는 70~72바이트 범위여야 한다")
        void signatureLengthShouldBeInExpectedRange() {
            // DER 인코딩 ECDSA 서명 구조:
            //   SEQUENCE (2) + INTEGER r (최대 33) + INTEGER s (최대 33)
            //   r, s 각각 32바이트 + 부호 바이트 최대 1바이트 = 최대 33바이트
            //   전체: 2(헤더) + 2(r 태그+길이) + 33(r) + 2(s 태그+길이) + 33(s) = 72바이트
            //   최솟값: r, s 앞 부호 바이트 없을 때 70바이트
            byte[] signature = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            assertThat(signature.length)
                    .as("DER-encoded P-256 ECDSA signature length must be between 70 and 72 bytes")
                    .isBetween(70, 72);
        }

        @Test
        @DisplayName("같은 데이터라도 서명할 때마다 다른 결과가 나와야 한다 (ECDSA 랜덤성)")
        void signaturesShouldBeDifferentForSameData() {
            // ECDSA 는 서명마다 랜덤 nonce(k) 를 사용하므로 같은 입력이라도 출력이 다름
            // 만약 같다면 랜덤 nonce 가 고정된 것 → 심각한 보안 취약점
            byte[] sig1 = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            byte[] sig2 = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            assertThat(sig1)
                    .as("ECDSA signatures for same data must differ (random nonce)")
                    .isNotEqualTo(sig2);
        }

        @Test
        @DisplayName("빈 데이터(empty byte array)도 서명할 수 있어야 한다")
        void shouldSignEmptyData() {
            byte[] signature = cryptoService.sign(new byte[0], keyPair.getPrivate());
            assertThat(signature).isNotNull().isNotEmpty();
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 3. 서명 검증 테스트
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("verify() — ECDSA 서명 검증")
    class VerifyTests {

        @Test
        @DisplayName("올바른 서명은 검증에 성공해야 한다")
        void validSignatureShouldVerify() {
            byte[] signature = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            boolean result = cryptoService.verify(SAMPLE_DATA, signature, keyPair.getPublic());
            assertThat(result)
                    .as("Valid signature must verify successfully")
                    .isTrue();
        }

        @Test
        @DisplayName("데이터가 변조되면 검증에 실패해야 한다")
        void tamperedDataShouldFailVerification() {
            byte[] signature = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());

            // 데이터 마지막 바이트 변조
            byte[] tamperedData = SAMPLE_DATA.clone();
            tamperedData[tamperedData.length - 1] ^= 0xFF;

            boolean result = cryptoService.verify(tamperedData, signature, keyPair.getPublic());
            assertThat(result)
                    .as("Tampered data must fail verification")
                    .isFalse();
        }

        @Test
        @DisplayName("서명이 변조되면 검증에 실패해야 한다")
        void tamperedSignatureShouldFailVerification() {
            byte[] signature = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());

            // 서명 마지막 바이트 변조
            byte[] tamperedSig = signature.clone();
            tamperedSig[tamperedSig.length - 1] ^= 0xFF;

            boolean result = cryptoService.verify(SAMPLE_DATA, tamperedSig, keyPair.getPublic());
            assertThat(result)
                    .as("Tampered signature must fail verification")
                    .isFalse();
        }

        @Test
        @DisplayName("다른 키쌍의 공개키로 검증하면 실패해야 한다")
        void wrongPublicKeyShouldFailVerification() {
            // SGP.22 핵심 보안 요구사항:
            // 올바른 개인키로 서명 → 다른 공개키로 검증 시 반드시 실패
            // (eUICC 가 위조된 SM-DP+ 를 거부하는 근거)
            byte[] signature = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());

            KeyPair differentKeyPair = cryptoService.generateKeyPair();
            boolean result = cryptoService.verify(SAMPLE_DATA, signature, differentKeyPair.getPublic());

            assertThat(result)
                    .as("Signature verified with wrong public key must fail")
                    .isFalse();
        }

        @Test
        @DisplayName("서명-검증 라운드트립: 여러 데이터에 대해 일관되게 동작해야 한다")
        void roundTripShouldWorkForVariousData() {
            // 다양한 크기의 데이터로 라운드트립 검증
            byte[][] testDataSet = {
                    new byte[]{0x00},                          // 1바이트
                    new byte[16],                              // 16바이트 (eUICC Challenge 크기)
                    "SGP.22 TransactionID".getBytes(),         // 임의 문자열
                    new byte[256]                              // 256바이트 (큰 데이터)
            };

            for (byte[] data : testDataSet) {
                byte[] sig = cryptoService.sign(data, keyPair.getPrivate());
                boolean valid = cryptoService.verify(data, sig, keyPair.getPublic());
                assertThat(valid)
                        .as("Round-trip must succeed for data of length %d", data.length)
                        .isTrue();
            }
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 4. SubjectKeyIdentifier 추출 테스트
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("extractSubjectKeyIdentifier() — SKI 추출")
    class SubjectKeyIdentifierTests {

        @Test
        @DisplayName("SKI 길이는 SHA-1 출력인 20바이트여야 한다")
        void skiShouldBe20Bytes() {
            byte[] ski = cryptoService.extractSubjectKeyIdentifier(keyPair.getPublic());
            assertThat(ski)
                    .as("SKI (SHA-1 of public key) must be 20 bytes")
                    .hasSize(20);
        }

        @Test
        @DisplayName("같은 공개키에 대해 항상 동일한 SKI 를 반환해야 한다 (결정론적)")
        void skiShouldBeDeterministic() {
            // SKI 는 공개키의 해시이므로 입력이 같으면 출력도 항상 같아야 함
            byte[] ski1 = cryptoService.extractSubjectKeyIdentifier(keyPair.getPublic());
            byte[] ski2 = cryptoService.extractSubjectKeyIdentifier(keyPair.getPublic());
            assertThat(ski1)
                    .as("SKI must be deterministic for the same public key")
                    .isEqualTo(ski2);
        }

        @Test
        @DisplayName("다른 공개키는 다른 SKI 를 가져야 한다")
        void differentKeysShouldHaveDifferentSki() {
            KeyPair anotherKeyPair = cryptoService.generateKeyPair();
            byte[] ski1 = cryptoService.extractSubjectKeyIdentifier(keyPair.getPublic());
            byte[] ski2 = cryptoService.extractSubjectKeyIdentifier(anotherKeyPair.getPublic());
            assertThat(ski1)
                    .as("Different public keys must produce different SKIs")
                    .isNotEqualTo(ski2);
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 5. null 입력 방어 테스트
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("Null Safety — null 입력 방어")
    class NullSafetyTests {

        @Test
        @DisplayName("sign(): data=null 이면 IllegalArgumentException")
        void signWithNullDataShouldThrow() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> cryptoService.sign(null, keyPair.getPrivate()))
                    .withMessageContaining("data must not be null");
        }

        @Test
        @DisplayName("sign(): privateKey=null 이면 IllegalArgumentException")
        void signWithNullPrivateKeyShouldThrow() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> cryptoService.sign(SAMPLE_DATA, null))
                    .withMessageContaining("privateKey must not be null");
        }

        @Test
        @DisplayName("verify(): data=null 이면 IllegalArgumentException")
        void verifyWithNullDataShouldThrow() {
            byte[] sig = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> cryptoService.verify(null, sig, keyPair.getPublic()))
                    .withMessageContaining("data must not be null");
        }

        @Test
        @DisplayName("verify(): signature=null 이면 IllegalArgumentException")
        void verifyWithNullSignatureShouldThrow() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> cryptoService.verify(SAMPLE_DATA, null, keyPair.getPublic()))
                    .withMessageContaining("signature must not be null");
        }

        @Test
        @DisplayName("verify(): publicKey=null 이면 IllegalArgumentException")
        void verifyWithNullPublicKeyShouldThrow() {
            byte[] sig = cryptoService.sign(SAMPLE_DATA, keyPair.getPrivate());
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> cryptoService.verify(SAMPLE_DATA, sig, null))
                    .withMessageContaining("publicKey must not be null");
        }

        @Test
        @DisplayName("extractSubjectKeyIdentifier(): publicKey=null 이면 IllegalArgumentException")
        void skiWithNullPublicKeyShouldThrow() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> cryptoService.extractSubjectKeyIdentifier(null))
                    .withMessageContaining("publicKey must not be null");
        }
    }
}
