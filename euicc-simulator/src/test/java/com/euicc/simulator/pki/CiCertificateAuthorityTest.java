package com.euicc.simulator.pki;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Date;

import static org.assertj.core.api.Assertions.*;

/**
 * {@link CiCertificateAuthority} 테스트.
 *
 * <h3>테스트 구성</h3>
 * <ul>
 *   <li>SelfSignedCert : 루트 인증서 필드 검증</li>
 *   <li>IssueSubCert   : 하위 인증서 발급 검증 (CA / 말단)</li>
 *   <li>ChainBinding   : SKI-AKI 체인 연결 검증</li>
 * </ul>
 */
@SpringBootTest
class CiCertificateAuthorityTest {

    @Autowired
    private CiCertificateAuthority ci;

    @Autowired
    private EcdsaCryptoService cryptoService;

    // ══════════════════════════════════════════════════════════════
    // 1. CI 루트 인증서 (자체 서명) 검증
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("CI 루트 인증서 (Self-Signed) 검증")
    class SelfSignedCertTests {

        @Test
        @DisplayName("CI 인증서는 null 이 아니어야 한다")
        void ciCertShouldNotBeNull() {
            assertThat(ci.getCertificate()).isNotNull();
            assertThat(ci.getPublicKey()).isNotNull();
            assertThat(ci.getSubjectKeyIdentifier()).isNotNull();
        }

        @Test
        @DisplayName("CI 루트 인증서의 Subject 와 Issuer DN 이 동일해야 한다 (자체 서명)")
        void subjectAndIssuerShouldBeEqualForSelfSigned() {
            X509Certificate cert = ci.getCertificate();

            // 자체 서명 인증서: Subject == Issuer
            assertThat(cert.getSubjectX500Principal().getName())
                    .as("Self-signed: Subject DN must equal Issuer DN")
                    .isEqualTo(cert.getIssuerX500Principal().getName());
        }

        @Test
        @DisplayName("CI 인증서는 X.509 v3 여야 한다")
        void certVersionShouldBeV3() {
            // X.509 v3 = version 값 2 (0-indexed)
            assertThat(ci.getCertificate().getVersion())
                    .as("Certificate must be X.509 v3 (version=3)")
                    .isEqualTo(3);
        }

        @Test
        @DisplayName("CI 인증서의 공개키 알고리즘은 EC 여야 한다")
        void certPublicKeyAlgorithmShouldBeEc() {
            assertThat(ci.getCertificate().getPublicKey().getAlgorithm())
                    .as("CI certificate public key algorithm must be EC")
                    .isEqualTo("EC");
        }

        @Test
        @DisplayName("CI 인증서는 현재 시점에 유효해야 한다")
        void certShouldBeCurrentlyValid() {
            X509Certificate cert = ci.getCertificate();
            Date now = new Date();

            assertThat(now)
                    .as("Current time must be after notBefore")
                    .isAfterOrEqualTo(cert.getNotBefore());
            assertThat(now)
                    .as("Current time must be before notAfter")
                    .isBefore(cert.getNotAfter());
        }

        @Test
        @DisplayName("CI 루트 인증서는 자기 자신의 공개키로 서명 검증이 되어야 한다")
        void selfSignedCertShouldVerifyWithOwnPublicKey() throws Exception {
            // 자체 서명 검증: verify(CI 공개키) 가 예외 없이 통과해야 함
            assertThatCode(() -> ci.getCertificate().verify(ci.getPublicKey()))
                    .as("Self-signed CI certificate must be verifiable with its own public key")
                    .doesNotThrowAnyException();
        }

        @Test
        @DisplayName("CI 인증서의 KeyUsage 에 keyCertSign, cRLSign 이 포함되어야 한다")
        void certKeyUsageShouldIncludeCertSignAndCrlSign() {
            // getKeyUsage() 반환값: boolean[9] 배열
            // index 5 = keyCertSign, index 6 = cRLSign (RFC 5280 §4.2.1.3)
            boolean[] keyUsage = ci.getCertificate().getKeyUsage();
            assertThat(keyUsage).isNotNull();
            assertThat(keyUsage[5])
                    .as("CI certificate must have keyCertSign (index 5)")
                    .isTrue();
            assertThat(keyUsage[6])
                    .as("CI certificate must have cRLSign (index 6)")
                    .isTrue();
        }

        @Test
        @DisplayName("CI 인증서의 BasicConstraints 가 CA:TRUE 여야 한다")
        void certBasicConstraintsShouldBeCa() {
            // getBasicConstraints() : CA 이면 pathLen (>=0), CA 아니면 -1
            int pathLen = ci.getCertificate().getBasicConstraints();
            assertThat(pathLen)
                    .as("CI certificate BasicConstraints must indicate CA (pathLen >= 0)")
                    .isGreaterThanOrEqualTo(0);
        }

        @Test
        @DisplayName("SKI 는 20바이트 (SHA-1) 여야 한다")
        void skiShouldBe20Bytes() {
            assertThat(ci.getSubjectKeyIdentifier())
                    .as("CI SubjectKeyIdentifier must be 20 bytes (SHA-1)")
                    .hasSize(20);
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 2. 하위 인증서 발급 검증
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("하위 인증서 발급 (issue()) 검증")
    class IssueSubCertTests {

        @Test
        @DisplayName("CA 인증서 발급: BasicConstraints=CA:TRUE, KeyUsage=keyCertSign+cRLSign")
        void issuedCaCertShouldHaveCaExtensions() {
            KeyPair subKeyPair = cryptoService.generateKeyPair();
            X500Name subDN = new X500Name("CN=Test EUM CA, O=TestEUM, C=KR");

            X509Certificate subCert = ci.issue(subKeyPair.getPublic(), subDN, true, 3650);

            // BasicConstraints: CA:TRUE
            assertThat(subCert.getBasicConstraints())
                    .as("Issued CA cert must have BasicConstraints CA:TRUE")
                    .isGreaterThanOrEqualTo(0);

            // KeyUsage: keyCertSign (index 5)
            boolean[] keyUsage = subCert.getKeyUsage();
            assertThat(keyUsage[5])
                    .as("Issued CA cert must have keyCertSign")
                    .isTrue();
        }

        @Test
        @DisplayName("말단 인증서 발급: BasicConstraints=CA:FALSE, KeyUsage=digitalSignature")
        void issuedEndEntityCertShouldHaveEndEntityExtensions() {
            KeyPair endKeyPair = cryptoService.generateKeyPair();
            X500Name endDN = new X500Name("CN=TestEuicc, O=TestEUM, C=KR");

            X509Certificate endCert = ci.issue(endKeyPair.getPublic(), endDN, false, 3650);

            // BasicConstraints: CA:FALSE → -1
            assertThat(endCert.getBasicConstraints())
                    .as("End-entity cert must have BasicConstraints CA:FALSE (-1)")
                    .isEqualTo(-1);

            // KeyUsage: digitalSignature (index 0)
            boolean[] keyUsage = endCert.getKeyUsage();
            assertThat(keyUsage[0])
                    .as("End-entity cert must have digitalSignature")
                    .isTrue();
        }

        @Test
        @DisplayName("발급된 인증서의 Issuer DN 이 CI 의 Subject DN 과 같아야 한다")
        void issuedCertIssuerShouldMatchCiSubject() {
            KeyPair subKeyPair = cryptoService.generateKeyPair();
            X500Name subDN = new X500Name("CN=Sub Entity, O=Test, C=KR");

            X509Certificate subCert = ci.issue(subKeyPair.getPublic(), subDN, false, 3650);

            // 발급된 인증서의 Issuer = CI 의 Subject
            assertThat(subCert.getIssuerX500Principal().getName())
                    .as("Issued cert issuer must match CI subject DN")
                    .isEqualTo(ci.getCertificate().getSubjectX500Principal().getName());
        }

        @Test
        @DisplayName("발급된 인증서는 CI 공개키로 서명 검증이 되어야 한다")
        void issuedCertShouldVerifyWithCiPublicKey() {
            KeyPair subKeyPair = cryptoService.generateKeyPair();
            X500Name subDN = new X500Name("CN=Sub Entity, O=Test, C=KR");

            X509Certificate subCert = ci.issue(subKeyPair.getPublic(), subDN, false, 3650);

            // 발급된 인증서를 CI 공개키로 검증 → 예외 없어야 함
            assertThatCode(() -> subCert.verify(ci.getPublicKey()))
                    .as("Issued certificate must be verifiable with CI public key")
                    .doesNotThrowAnyException();
        }

        @Test
        @DisplayName("다른 CA 의 공개키로 서명 검증 시 실패해야 한다")
        void issuedCertShouldNotVerifyWithWrongPublicKey() {
            KeyPair subKeyPair = cryptoService.generateKeyPair();
            X500Name subDN = new X500Name("CN=Sub Entity, O=Test, C=KR");
            X509Certificate subCert = ci.issue(subKeyPair.getPublic(), subDN, false, 3650);

            // 관계없는 키쌍의 공개키로 검증 → 예외 발생해야 함
            KeyPair unrelatedKeyPair = cryptoService.generateKeyPair();
            assertThatThrownBy(() -> subCert.verify(unrelatedKeyPair.getPublic()))
                    .as("Certificate must NOT verify with an unrelated public key")
                    .isInstanceOf(Exception.class);
        }

        @Test
        @DisplayName("발급된 인증서들은 서로 다른 시리얼 넘버를 가져야 한다")
        void issuedCertsShouldHaveDifferentSerialNumbers() {
            KeyPair kp1 = cryptoService.generateKeyPair();
            KeyPair kp2 = cryptoService.generateKeyPair();
            X500Name dn = new X500Name("CN=Test, C=KR");

            X509Certificate cert1 = ci.issue(kp1.getPublic(), dn, false, 365);
            X509Certificate cert2 = ci.issue(kp2.getPublic(), dn, false, 365);

            assertThat(cert1.getSerialNumber())
                    .as("Each issued certificate must have a unique serial number")
                    .isNotEqualTo(cert2.getSerialNumber());
        }
    }

    // ══════════════════════════════════════════════════════════════
    // 3. SKI-AKI 체인 연결 검증
    // ══════════════════════════════════════════════════════════════
    @Nested
    @DisplayName("SKI-AKI 체인 연결 검증")
    class ChainBindingTests {

        @Test
        @DisplayName("CI 의 SKI 가 발급된 하위 인증서의 AKI 와 일치해야 한다")
        void ciSkiShouldMatchSubCertAki() throws Exception {
            KeyPair subKeyPair = cryptoService.generateKeyPair();
            X500Name subDN = new X500Name("CN=Sub CA, C=KR");

            X509Certificate subCert = ci.issue(subKeyPair.getPublic(), subDN, true, 3650);

            // AKI 확장에서 keyIdentifier 추출
            // OID 2.5.29.35 = AuthorityKeyIdentifier
            byte[] akiExtValue = subCert.getExtensionValue("2.5.29.35");
            assertThat(akiExtValue)
                    .as("Issued certificate must have AuthorityKeyIdentifier extension")
                    .isNotNull();

            // BC 파싱: OCTET STRING 래핑 벗겨내기
            org.bouncycastle.asn1.ASN1OctetString akiOctet =
                    org.bouncycastle.asn1.ASN1OctetString.getInstance(akiExtValue);
            org.bouncycastle.asn1.x509.AuthorityKeyIdentifier aki =
                    org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
                            .getInstance(akiOctet.getOctets());

            byte[] akiKeyId = aki.getKeyIdentifier();
            byte[] ciSki    = ci.getSubjectKeyIdentifier();

            assertThat(akiKeyId)
                    .as("Sub cert AKI must match CI SKI")
                    .isEqualTo(ciSki);
        }
    }
}
