package com.euicc.simulator.pki;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.security.KeyPair;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.*;

/**
 * {@link EumCertificateAuthority} 테스트.
 *
 * <h3>테스트 구성</h3>
 * <ul>
 *   <li>EumCaCert     : EUM CA 인증서 자체 필드 검증</li>
 *   <li>EuiccCert     : eUICC 단말 인증서 발급 및 필드 검증</li>
 *   <li>ChainBinding  : CI → EUM → eUICC 3단계 체인 연결 검증</li>
 *   <li>NullSafety    : null/blank 입력 방어 검증</li>
 * </ul>
 */
@SpringBootTest
class EumCertificateAuthorityTest {

    @Autowired
    private EumCertificateAuthority eum;

    @Autowired
    private CiCertificateAuthority ci;

    @Autowired
    private EcdsaCryptoService cryptoService;

    /** 테스트용 EID (SGP.29 형식: 32자리 hex) */
    private static final String TEST_EID = "89049032123451234512345678901234";

    // ══════════════════════════════════════════════════════════════
    // 1. EUM CA 인증서 검증
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("EUM CA 인증서 검증")
    class EumCaCertTests {

        @Test
        @DisplayName("EUM CA 인증서와 공개키는 null 이 아니어야 한다")
        void eumCertAndPublicKeyShouldNotBeNull() {
            assertThat(eum.getCertificate()).isNotNull();
            assertThat(eum.getPublicKey()).isNotNull();
            assertThat(eum.getSubjectKeyIdentifier()).isNotNull();
        }

        @Test
        @DisplayName("EUM CA 인증서는 CI 공개키로 서명 검증이 되어야 한다")
        void eumCertShouldBeSignedByCi() {
            // CI 가 EUM CA 인증서를 서명했으므로 CI 공개키로 검증해야 함
            assertThatCode(() -> eum.getCertificate().verify(ci.getPublicKey()))
                    .as("EUM CA certificate must be verifiable with CI public key")
                    .doesNotThrowAnyException();
        }

        @Test
        @DisplayName("EUM CA 인증서의 Issuer DN 이 CI Subject DN 과 일치해야 한다")
        void eumCertIssuerShouldMatchCiSubject() {
            assertThat(eum.getCertificate().getIssuerX500Principal().getName())
                    .as("EUM CA certificate issuer must match CI subject DN")
                    .isEqualTo(ci.getCertificate().getSubjectX500Principal().getName());
        }

        @Test
        @DisplayName("EUM CA 인증서의 BasicConstraints 는 CA:TRUE 여야 한다")
        void eumCertShouldBeCa() {
            // getBasicConstraints() >= 0 이면 CA
            assertThat(eum.getCertificate().getBasicConstraints())
                    .as("EUM CA certificate must have BasicConstraints CA:TRUE")
                    .isGreaterThanOrEqualTo(0);
        }

        @Test
        @DisplayName("EUM CA 인증서의 KeyUsage 에 keyCertSign 이 포함되어야 한다")
        void eumCertKeyUsageShouldIncludeCertSign() {
            // boolean[9]: index 5 = keyCertSign
            boolean[] keyUsage = eum.getCertificate().getKeyUsage();
            assertThat(keyUsage).isNotNull();
            assertThat(keyUsage[5])
                    .as("EUM CA certificate must have keyCertSign")
                    .isTrue();
        }

        @Test
        @DisplayName("EUM CA 인증서의 AKI 가 CI 의 SKI 와 일치해야 한다")
        void eumCertAkiShouldMatchCiSki() throws Exception {
            byte[] akiExtRaw = eum.getCertificate().getExtensionValue("2.5.29.35");
            assertThat(akiExtRaw).isNotNull();

            // OCTET STRING 래핑 벗기기 → AKI 파싱
            byte[] akiKeyId = AuthorityKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(akiExtRaw).getOctets())
                    .getKeyIdentifier();

            assertThat(akiKeyId)
                    .as("EUM CA cert AKI must match CI SKI")
                    .isEqualTo(ci.getSubjectKeyIdentifier());
        }

        @Test
        @DisplayName("EUM CA 의 SKI 는 20바이트 여야 한다")
        void eumSkiShouldBe20Bytes() {
            assertThat(eum.getSubjectKeyIdentifier())
                    .as("EUM SKI must be 20 bytes")
                    .hasSize(20);
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 2. eUICC 단말 인증서 발급 검증
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("eUICC 단말 인증서 (CERT.EUICC.ECDSA) 발급 검증")
    class EuiccCertTests {

        @Test
        @DisplayName("발급된 eUICC 인증서는 null 이 아니어야 한다")
        void issuedEuiccCertShouldNotBeNull() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);
            assertThat(cert).isNotNull();
        }

        @Test
        @DisplayName("eUICC 인증서는 EUM CA 공개키로 서명 검증이 되어야 한다")
        void euiccCertShouldBeSignedByEum() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            assertThatCode(() -> cert.verify(eum.getPublicKey()))
                    .as("eUICC certificate must be verifiable with EUM public key")
                    .doesNotThrowAnyException();
        }

        @Test
        @DisplayName("eUICC 인증서의 BasicConstraints 는 CA:FALSE 여야 한다")
        void euiccCertShouldNotBeCa() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // -1 이면 CA:FALSE (말단 엔티티)
            assertThat(cert.getBasicConstraints())
                    .as("eUICC certificate must have BasicConstraints CA:FALSE (-1)")
                    .isEqualTo(-1);
        }

        @Test
        @DisplayName("eUICC 인증서의 KeyUsage 는 digitalSignature 여야 한다")
        void euiccCertKeyUsageShouldBeDigitalSignature() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // boolean[9]: index 0 = digitalSignature
            boolean[] keyUsage = cert.getKeyUsage();
            assertThat(keyUsage).isNotNull();
            assertThat(keyUsage[0])
                    .as("eUICC cert must have digitalSignature KeyUsage")
                    .isTrue();

            // keyCertSign (index 5) 은 없어야 함
            assertThat(keyUsage[5])
                    .as("eUICC cert must NOT have keyCertSign KeyUsage")
                    .isFalse();
        }

        @Test
        @DisplayName("eUICC 인증서의 Subject CN 이 EID 와 일치해야 한다")
        void euiccCertSubjectShouldContainEid() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // Subject DN: "CN=<EID>"
            String subjectDn = cert.getSubjectX500Principal().getName();
            assertThat(subjectDn)
                    .as("eUICC cert Subject CN must contain EID")
                    .contains(TEST_EID);
        }

        @Test
        @DisplayName("eUICC 인증서에 SubjectAltName (EID OtherName) 확장이 있어야 한다")
        void euiccCertShouldHaveSubjectAltNameWithEid() throws Exception {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // OID 2.5.29.17 = SubjectAltName
            byte[] sanExtRaw = cert.getExtensionValue("2.5.29.17");
            assertThat(sanExtRaw)
                    .as("eUICC cert must have SubjectAltName extension")
                    .isNotNull();

            // OCTET STRING 래핑 벗기기 → GeneralNames 파싱
            byte[] sanContent = ASN1OctetString.getInstance(sanExtRaw).getOctets();
            ASN1Sequence generalNames = ASN1Sequence.getInstance(sanContent);
            assertThat(generalNames.size())
                    .as("SubjectAltName must contain at least one GeneralName")
                    .isGreaterThan(0);

            // GeneralNames 를 DER 문자열로 변환해 EID 포함 여부 확인
            // (OtherName 내부의 UTF8String EID 값)
            String sanString = new String(sanContent);
            assertThat(sanString)
                    .as("SubjectAltName must contain EID value")
                    .contains(TEST_EID);
        }

        @Test
        @DisplayName("eUICC 인증서의 AKI 가 EUM CA 의 SKI 와 일치해야 한다")
        void euiccCertAkiShouldMatchEumSki() throws Exception {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate cert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            byte[] akiExtRaw = cert.getExtensionValue("2.5.29.35");
            assertThat(akiExtRaw).isNotNull();

            byte[] akiKeyId = AuthorityKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(akiExtRaw).getOctets())
                    .getKeyIdentifier();

            assertThat(akiKeyId)
                    .as("eUICC cert AKI must match EUM CA SKI")
                    .isEqualTo(eum.getSubjectKeyIdentifier());
        }

        @Test
        @DisplayName("서로 다른 EID 로 발급된 인증서는 다른 Subject DN 을 가져야 한다")
        void differentEidsShouldProduceDifferentSubjectDns() {
            KeyPair kp1 = cryptoService.generateKeyPair();
            KeyPair kp2 = cryptoService.generateKeyPair();

            String eid1 = "89049032111111111111111111111111";
            String eid2 = "89049032222222222222222222222222";

            X509Certificate cert1 = eum.issueEuiccCertificate(kp1.getPublic(), eid1);
            X509Certificate cert2 = eum.issueEuiccCertificate(kp2.getPublic(), eid2);

            assertThat(cert1.getSubjectX500Principal().getName())
                    .as("Certificates for different EIDs must have different Subject DNs")
                    .isNotEqualTo(cert2.getSubjectX500Principal().getName());
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 3. CI → EUM → eUICC 3단계 체인 검증
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("CI → EUM → eUICC 3단계 체인 연결 검증")
    class ChainBindingTests {

        @Test
        @DisplayName("CI 공개키로 EUM 인증서, EUM 공개키로 eUICC 인증서가 순서대로 검증되어야 한다")
        void fullChainShouldVerifyInOrder() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate euiccCert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // 1단계: CI 공개키 → EUM CA 인증서 검증
            assertThatCode(() -> eum.getCertificate().verify(ci.getPublicKey()))
                    .as("Step 1: EUM CA cert must verify with CI public key")
                    .doesNotThrowAnyException();

            // 2단계: EUM CA 공개키 → eUICC 인증서 검증
            assertThatCode(() -> euiccCert.verify(eum.getPublicKey()))
                    .as("Step 2: eUICC cert must verify with EUM public key")
                    .doesNotThrowAnyException();
        }

        @Test
        @DisplayName("CI 공개키로 eUICC 인증서를 직접 검증하면 실패해야 한다 (중간 CA 필요)")
        void euiccCertShouldNotVerifyDirectlyWithCiKey() {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate euiccCert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // eUICC 인증서는 EUM CA 가 서명했으므로 CI 공개키로 검증하면 실패
            assertThatThrownBy(() -> euiccCert.verify(ci.getPublicKey()))
                    .as("eUICC cert must NOT verify with CI public key (signed by EUM, not CI)")
                    .isInstanceOf(Exception.class);
        }

        @Test
        @DisplayName("AKI 체인: CI.SKI == EUM.AKI, EUM.SKI == eUICC.AKI")
        void akiSkiChainShouldBeConsistent() throws Exception {
            KeyPair euiccKp = cryptoService.generateKeyPair();
            X509Certificate euiccCert = eum.issueEuiccCertificate(euiccKp.getPublic(), TEST_EID);

            // CI.SKI == EUM.AKI
            byte[] eumAki = extractAkiKeyIdentifier(eum.getCertificate());
            assertThat(eumAki)
                    .as("EUM cert AKI must equal CI SKI")
                    .isEqualTo(ci.getSubjectKeyIdentifier());

            // EUM.SKI == eUICC.AKI
            byte[] euiccAki = extractAkiKeyIdentifier(euiccCert);
            assertThat(euiccAki)
                    .as("eUICC cert AKI must equal EUM SKI")
                    .isEqualTo(eum.getSubjectKeyIdentifier());
        }

        /** X.509 인증서에서 AuthorityKeyIdentifier 의 keyIdentifier 를 추출 */
        private byte[] extractAkiKeyIdentifier(X509Certificate cert) throws Exception {
            byte[] akiExtRaw = cert.getExtensionValue("2.5.29.35");
            return AuthorityKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(akiExtRaw).getOctets())
                    .getKeyIdentifier();
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 4. null/blank 입력 방어 테스트
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("Null/Blank 입력 방어")
    class NullSafetyTests {

        @Test
        @DisplayName("issueEuiccCertificate(): eid=null 이면 IllegalArgumentException")
        void issueWithNullEidShouldThrow() {
            KeyPair kp = cryptoService.generateKeyPair();
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> eum.issueEuiccCertificate(kp.getPublic(), null))
                    .withMessageContaining("EID must not be null or blank");
        }

        @Test
        @DisplayName("issueEuiccCertificate(): eid=blank 이면 IllegalArgumentException")
        void issueWithBlankEidShouldThrow() {
            KeyPair kp = cryptoService.generateKeyPair();
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> eum.issueEuiccCertificate(kp.getPublic(), "   "))
                    .withMessageContaining("EID must not be null or blank");
        }

        @Test
        @DisplayName("issueEuiccCertificate(): publicKey=null 이면 IllegalArgumentException")
        void issueWithNullPublicKeyShouldThrow() {
            assertThatIllegalArgumentException()
                    .isThrownBy(() -> eum.issueEuiccCertificate(null, TEST_EID))
                    .withMessageContaining("eUICC public key must not be null");
        }
    }
}
