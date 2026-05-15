package com.euicc.simulator.pki;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

/**
 * GSMA Certificate Issuer (CI) 스텁 — PKI 트러스트 체인의 최상위 루트 CA.
 *
 * <h3>SGP.22 스펙 근거</h3>
 * <ul>
 *   <li>섹션 2.6.3 "Public Key Infrastructure":
 *       모든 RSP 엔티티(SM-DP+, SM-DS, EUM, eUICC)의 인증서는
 *       GSMA CI 가 서명한 체인으로 검증되어야 한다.</li>
 *   <li>섹션 4.5.2 "Certificates":
 *       CERT.CI.ECDSA = CI 의 자체 서명 루트 인증서.
 *       eUICC 의 ECASD 에 PK.CI.ECDSA 가 사전 탑재되어
 *       오프카드 엔티티(SM-DP+, SM-DS) 인증서 검증에 사용된다.</li>
 * </ul>
 *
 * <h3>실제 환경과의 차이</h3>
 * <p>실제 GSMA CI 는 오프라인으로 엄격히 관리되며 인증서 발급 절차가
 * SGP.14 에 명시되어 있다. 이 스텁은 프로토타입용으로 앱 기동 시
 * 인메모리 키쌍과 자체 서명 인증서를 자동 생성한다.</p>
 *
 * <h3>발급 가능한 하위 인증서</h3>
 * <ul>
 *   <li>EUM CA 인증서 (CERT.EUM.ECDSA) — {@link EumCertificateAuthority} 초기화 시 사용</li>
 *   <li>SM-DP+ 인증서 (CERT.DPauth.ECDSA, CERT.DPpb.ECDSA) — Phase 3 SM-DP+ 구현 시</li>
 *   <li>SM-DS 인증서 (CERT.DSauth.ECDSA) — Phase 2 SM-DS 구현 시</li>
 * </ul>
 */
@Component
public class CiCertificateAuthority {

    private static final Logger log = LoggerFactory.getLogger(CiCertificateAuthority.class);

    /** SGP.22 섹션 2.6.7: 모든 인증서 서명은 SHA256withECDSA 사용 */
    private static final String SIGNING_ALGORITHM = "SHA256withECDSA";

    /**
     * CI 루트 인증서 Subject DN.
     * 실제 GSMA CI DN 은 SGP.14 에 정의되어 있으나, 프로토타입은 테스트용 DN 사용.
     */
    private static final String CI_SUBJECT_DN = "CN=Test GSMA CI, O=GSMA, C=GB";

    // ── 의존성 주입 ────────────────────────────────────────────────────────────

    /** P-256 키쌍 생성 및 SKI 추출에 사용 */
    private final EcdsaCryptoService cryptoService;

    /**
     * CI 루트 인증서 유효기간 (일).
     * application.yml: euicc.pki.ci-validity-days (기본 7300일 = 약 20년)
     */
    @Value("${euicc.pki.ci-validity-days:7300}")
    private int ciValidityDays;

    // ── 내부 상태 (PostConstruct 에서 초기화) ─────────────────────────────────

    /** CI 의 P-256 키쌍. privateKey 로 하위 인증서에 서명한다. */
    private KeyPair keyPair;

    /**
     * CI 자체 서명 루트 인증서 (CERT.CI.ECDSA).
     * eUICC ECASD 에 PK.CI.ECDSA 로 탑재될 공개키를 포함한다.
     */
    private X509Certificate certificate;

    /** RFC 5280 방식으로 공개키에서 추출한 SubjectKeyIdentifier (20바이트) */
    private byte[] subjectKeyIdentifier;

    @Autowired
    public CiCertificateAuthority(EcdsaCryptoService cryptoService) {
        this.cryptoService = cryptoService;
    }

    // ── 초기화 ────────────────────────────────────────────────────────────────

    /**
     * 애플리케이션 기동 시 CI 키쌍과 자체 서명 루트 인증서를 생성한다.
     *
     * <p>생성 순서:</p>
     * <ol>
     *   <li>P-256 키쌍 생성</li>
     *   <li>X.509 v3 자체 서명 인증서 빌드</li>
     *   <li>SubjectKeyIdentifier 추출 및 저장</li>
     * </ol>
     */
    @PostConstruct
    public void initialize() {
        log.info("Initializing GSMA CI Certificate Authority (stub)...");

        // 1. P-256 키쌍 생성
        this.keyPair = cryptoService.generateKeyPair();

        // 2. 자체 서명 루트 인증서 생성
        this.certificate = buildSelfSignedCertificate();

        // 3. SubjectKeyIdentifier 추출
        this.subjectKeyIdentifier = cryptoService.extractSubjectKeyIdentifier(keyPair.getPublic());

        log.info("CI Certificate Authority initialized. subject='{}', ski={}",
                CI_SUBJECT_DN,
                EcdsaCryptoService.bytesToHex(subjectKeyIdentifier));
    }

    // ── 하위 인증서 서명 발급 ──────────────────────────────────────────────────

    /**
     * CI 개인키로 하위 엔티티의 인증서를 서명·발급한다.
     *
     * <p>발급 시 설정되는 X.509 확장 필드:</p>
     * <ul>
     *   <li><b>SubjectKeyIdentifier</b>: 피발급자 공개키의 SHA-1 해시 (RFC 5280)</li>
     *   <li><b>AuthorityKeyIdentifier</b>: CI 공개키의 SKI → 체인 연결 근거</li>
     *   <li><b>KeyUsage</b>: {@code isCa=true} 이면 keyCertSign + cRLSign,
     *       {@code false} 이면 digitalSignature</li>
     *   <li><b>BasicConstraints</b>: {@code isCa=true} 이면 CA:TRUE (pathLen 제한 없음),
     *       {@code false} 이면 CA:FALSE</li>
     * </ul>
     *
     * @param subjectPublicKey 피발급자의 공개키
     * @param subjectDN        피발급자의 Distinguished Name (X.500 형식)
     * @param isCa             중간 CA 인증서 여부
     *                         ({@code true}: EUM CA 등, {@code false}: 말단 엔티티)
     * @param validityDays     인증서 유효기간 (일)
     * @return CI 가 서명한 X.509 v3 인증서
     */
    public X509Certificate issue(PublicKey subjectPublicKey,
                                 X500Name subjectDN,
                                 boolean isCa,
                                 int validityDays) {
        try {
            log.debug("Issuing certificate. subject='{}', isCa={}, validityDays={}",
                    subjectDN, isCa, validityDays);

            // ── 유효기간 설정 ──────────────────────────────────────────────
            Instant now = Instant.now();
            Date notBefore = Date.from(now);
            Date notAfter  = Date.from(now.plus(validityDays, ChronoUnit.DAYS));

            // ── 시리얼 넘버: 충돌 방지를 위해 SecureRandom 으로 128비트 생성 ──
            BigInteger serialNumber = new BigInteger(128, new SecureRandom());

            // ── X.509 v3 인증서 빌더 ─────────────────────────────────────
            // Issuer = CI 의 Subject DN
            X500Name issuerDN = new X500Name(CI_SUBJECT_DN);
            X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    issuerDN,
                    serialNumber,
                    notBefore,
                    notAfter,
                    subjectDN,
                    subjectPublicKey
            );

            // ── X.509 확장 필드 추가 ──────────────────────────────────────
            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

            // SubjectKeyIdentifier: 피발급자 공개키 식별자 (RFC 5280 §4.2.1.2)
            certBuilder.addExtension(
                    Extension.subjectKeyIdentifier,
                    false, // non-critical
                    extUtils.createSubjectKeyIdentifier(subjectPublicKey)
            );

            // AuthorityKeyIdentifier: 발급자(CI) 공개키 식별자 (RFC 5280 §4.2.1.1)
            // 체인 검증 시 발급자를 찾는 근거로 사용됨
            certBuilder.addExtension(
                    Extension.authorityKeyIdentifier,
                    false, // non-critical
                    extUtils.createAuthorityKeyIdentifier(certificate)
            );

            // BasicConstraints: CA 여부와 경로 깊이 제한 (RFC 5280 §4.2.1.9)
            certBuilder.addExtension(
                    Extension.basicConstraints,
                    true, // critical: CA 여부는 critical 로 설정해야 함
                    new BasicConstraints(isCa)
            );

            // KeyUsage: 키 사용 목적 제한 (RFC 5280 §4.2.1.3)
            int keyUsageBits = isCa
                    ? KeyUsage.keyCertSign | KeyUsage.cRLSign // CA: 인증서 서명 + CRL 서명
                    : KeyUsage.digitalSignature;               // 말단: 디지털 서명만
            certBuilder.addExtension(
                    Extension.keyUsage,
                    true, // critical
                    new KeyUsage(keyUsageBits)
            );

            // ── CI 개인키로 서명 ─────────────────────────────────────────
            ContentSigner signer = new JcaContentSignerBuilder(SIGNING_ALGORITHM)
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(keyPair.getPrivate());

            // BC 내부 홀더 → JCE X509Certificate 변환
            X509Certificate issuedCert = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .getCertificate(certBuilder.build(signer));

            log.info("Certificate issued by CI. subject='{}', serial={}, isCa={}",
                    subjectDN, serialNumber.toString(16).toUpperCase(), isCa);
            return issuedCert;

        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 not available for SKI computation", e);
        } catch (OperatorCreationException e) {
            throw new IllegalStateException("Failed to create content signer with CI private key", e);
        } catch (CertificateException e) {
            throw new IllegalStateException("Failed to convert BC certificate to JCE certificate", e);
        } catch (Exception e) {
            throw new RuntimeException("Unexpected error during certificate issuance", e);
        }
    }

    // ── Getter ────────────────────────────────────────────────────────────────

    /** CI 루트 인증서 (CERT.CI.ECDSA). eUICC ECASD 탑재 및 체인 검증 기준. */
    public X509Certificate getCertificate() {
        return certificate;
    }

    /** CI 공개키 (PK.CI.ECDSA). eUICC ECASD 에 저장되어 오프카드 엔티티 검증에 사용. */
    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }

    /**
     * CI 인증서의 SubjectKeyIdentifier (20바이트).
     * 하위 인증서의 AuthorityKeyIdentifier 와 일치해야 체인이 성립한다.
     */
    public byte[] getSubjectKeyIdentifier() {
        return subjectKeyIdentifier.clone(); // 방어적 복사
    }

    // ── 내부 헬퍼 ─────────────────────────────────────────────────────────────

    /**
     * CI 자체 서명(Self-Signed) 루트 인증서를 빌드한다.
     *
     * <p>자체 서명 인증서의 특징:</p>
     * <ul>
     *   <li>Issuer DN == Subject DN (발급자 = 피발급자)</li>
     *   <li>AuthorityKeyIdentifier == SubjectKeyIdentifier</li>
     *   <li>BasicConstraints: CA:TRUE</li>
     *   <li>KeyUsage: keyCertSign + cRLSign</li>
     * </ul>
     *
     * @return 자체 서명된 CI 루트 X.509 v3 인증서
     */
    private X509Certificate buildSelfSignedCertificate() {
        try {
            Instant now      = Instant.now();
            Date notBefore   = Date.from(now);
            Date notAfter    = Date.from(now.plus(ciValidityDays, ChronoUnit.DAYS));
            BigInteger serial = new BigInteger(128, new SecureRandom());
            X500Name dn      = new X500Name(CI_SUBJECT_DN);

            // 자체 서명: Issuer = Subject = CI DN
            X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    dn,           // issuer
                    serial,
                    notBefore,
                    notAfter,
                    dn,           // subject (issuer 와 동일 → self-signed)
                    keyPair.getPublic()
            );

            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

            // SubjectKeyIdentifier
            certBuilder.addExtension(
                    Extension.subjectKeyIdentifier,
                    false,
                    extUtils.createSubjectKeyIdentifier(keyPair.getPublic())
            );

            // AuthorityKeyIdentifier: 자체 서명이므로 자신의 SKI 를 가리킴
            certBuilder.addExtension(
                    Extension.authorityKeyIdentifier,
                    false,
                    extUtils.createAuthorityKeyIdentifier(keyPair.getPublic())
            );

            // BasicConstraints: 루트 CA 이므로 CA:TRUE, pathLen 제한 없음
            certBuilder.addExtension(
                    Extension.basicConstraints,
                    true,
                    new BasicConstraints(true)
            );

            // KeyUsage: 루트 CA 는 keyCertSign + cRLSign
            certBuilder.addExtension(
                    Extension.keyUsage,
                    true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign)
            );

            // CI 자신의 개인키로 서명
            ContentSigner signer = new JcaContentSignerBuilder(SIGNING_ALGORITHM)
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(keyPair.getPrivate());

            X509Certificate cert = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .getCertificate(certBuilder.build(signer));

            log.debug("CI self-signed certificate built. serial={}", serial.toString(16).toUpperCase());
            return cert;

        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 not available for SKI computation", e);
        } catch (OperatorCreationException e) {
            throw new IllegalStateException("Failed to create content signer for CI self-signed cert", e);
        } catch (CertificateException e) {
            throw new IllegalStateException("Failed to convert CI self-signed certificate", e);
        } catch (Exception e) {
            throw new RuntimeException("Unexpected error building CI self-signed certificate", e);
        }
    }
}
