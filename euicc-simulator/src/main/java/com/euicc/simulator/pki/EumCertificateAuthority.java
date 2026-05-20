package com.euicc.simulator.pki;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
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
 * eUICC Manufacturer (EUM) Certificate Authority 스텁 — PKI 체인의 중간 CA.
 *
 * <h3>SGP.22 스펙 근거</h3>
 * <ul>
 *   <li>섹션 2.6.3 "Public Key Infrastructure":
 *       신뢰 체인: CI (Root) → EUM (Intermediate CA) → eUICC (End Entity).
 *       EUM 은 자신이 제조한 eUICC 마다 인증서를 발급한다.</li>
 *   <li>섹션 4.5.2.1 "CERT.EUM.ECDSA":
 *       CI 가 서명한 EUM 인증서. eUICC 의 ECASD 에 사전 탑재되며,
 *       SM-DP+ 가 eUICC 인증서 체인 검증 시 사용한다.</li>
 *   <li>섹션 4.5.2.1 "CERT.EUICC.ECDSA":
 *       EUM 이 서명한 eUICC 단말 인증서. Subject 의 SubjectAltName 에
 *       EID 가 포함되어야 한다 (OID: 2.23.146.1.2.1.0).</li>
 * </ul>
 *
 * <h3>인증서 체인</h3>
 * <pre>
 * CERT.CI.ECDSA  (self-signed, CA:TRUE)
 *   └─ CERT.EUM.ECDSA  (CI 서명, CA:TRUE, pathLen=0)
 *         └─ CERT.EUICC.ECDSA  (EUM 서명, CA:FALSE, SubjectAltName=EID)
 * </pre>
 *
 * <h3>pathLen=0 의 의미</h3>
 * <p>EUM CA 아래에 추가 CA 를 둘 수 없다. EUM 은 오직 eUICC 말단 인증서만 발급 가능.</p>
 */
@Component
public class EumCertificateAuthority {

    private static final Logger log = LoggerFactory.getLogger(EumCertificateAuthority.class);

    /** SGP.22 섹션 2.6.7: 모든 인증서 서명은 SHA256withECDSA */
    private static final String SIGNING_ALGORITHM = "SHA256withECDSA";

    /**
     * EUM CA Subject DN.
     * 실제 EUM 은 GSMA SAS-UP 인증을 받은 업체이지만, 프로토타입은 테스트용 DN 사용.
     */
    private static final String EUM_SUBJECT_DN = "CN=Test EUM CA, O=TestEUM, C=KR";

    /**
     * eUICC 인증서 SubjectAltName 에 EID 를 담을 때 사용하는 OID.
     *
     * <p>SGP.29 (EID Definition and Assignment Process) 에 정의된 OID:
     * {@code 2.23.146.1.2.1.0} = id-euicc-eid</p>
     *
     * <p>eUICC 인증서의 SubjectAltName extension 구조:
     * <pre>
     * SubjectAltName ::= GeneralNames
     * GeneralNames   ::= SEQUENCE OF GeneralName
     * GeneralName    ::= CHOICE { otherName [0] OtherName, ... }
     * OtherName      ::= SEQUENCE { type-id OID, value [0] ANY }
     * </pre>
     * EID 는 OtherName 형태로 인코딩된다.</p>
     */
    private static final ASN1ObjectIdentifier EID_OID =
            new ASN1ObjectIdentifier("2.23.146.1.2.1.0");

    // ── 의존성 주입 ────────────────────────────────────────────────────────────

    /** P-256 키쌍 생성 및 SKI 추출 */
    private final EcdsaCryptoService cryptoService;

    /** EUM CA 인증서 서명 발급자 */
    private final CiCertificateAuthority ci;

    /**
     * EUM CA 인증서 유효기간 (일).
     * application.yml: euicc.pki.eum-validity-days (기본 3650일 = 약 10년)
     */
    @Value("${euicc.pki.eum-validity-days:3650}")
    private int eumValidityDays;

    /**
     * eUICC 인증서 유효기간 (일).
     * application.yml: euicc.pki.euicc-validity-days (기본 3650일 = 약 10년)
     */
    @Value("${euicc.pki.euicc-validity-days:3650}")
    private int euiccValidityDays;

    // ── 내부 상태 ─────────────────────────────────────────────────────────────

    /** EUM CA 의 P-256 키쌍. privateKey 로 eUICC 인증서에 서명한다. */
    private KeyPair keyPair;

    /**
     * CI 가 서명한 EUM CA 인증서 (CERT.EUM.ECDSA).
     * eUICC 의 ECASD 에 탑재되어 체인 검증에 사용된다.
     */
    private X509Certificate certificate;

    /** EUM CA 공개키의 SubjectKeyIdentifier (20바이트) */
    private byte[] subjectKeyIdentifier;

    @Autowired
    public EumCertificateAuthority(EcdsaCryptoService cryptoService,
                                   CiCertificateAuthority ci) {
        this.cryptoService = cryptoService;
        this.ci = ci;
    }

    // ── 초기화 ────────────────────────────────────────────────────────────────

    /**
     * 앱 기동 시 EUM CA 키쌍 생성 및 CI 로부터 인증서 발급.
     *
     * <p>{@link CiCertificateAuthority#initialize()} 완료 후 실행되어야 하므로
     * {@code @DependsOn} 대신 생성자 주입으로 순서를 보장한다.</p>
     */
    @PostConstruct
    public void initialize() {
        log.info("Initializing EUM Certificate Authority (stub)...");

        // 1. EUM CA 용 P-256 키쌍 생성
        this.keyPair = cryptoService.generateKeyPair();

        // 2. CI 에게 EUM CA 인증서 서명 요청
        //    isCa=true, pathLen=0 → EUM 은 eUICC 말단 인증서만 발급 가능
        this.certificate = ci.issue(
                keyPair.getPublic(),
                new X500Name(EUM_SUBJECT_DN),
                true,           // CA 인증서
                eumValidityDays
        );

        // 3. SKI 추출
        this.subjectKeyIdentifier = cryptoService.extractSubjectKeyIdentifier(keyPair.getPublic());

        log.info("EUM Certificate Authority initialized. subject='{}', ski={}",
                EUM_SUBJECT_DN,
                EcdsaCryptoService.bytesToHex(subjectKeyIdentifier));
    }

    // ── eUICC 인증서 발급 ─────────────────────────────────────────────────────

    /**
     * 특정 eUICC 를 위한 단말 인증서 (CERT.EUICC.ECDSA) 를 발급한다.
     *
     * <h4>발급되는 인증서 특징</h4>
     * <ul>
     *   <li>Subject DN: {@code CN=<EID>} 형식</li>
     *   <li>SubjectAltName: OtherName { OID=2.23.146.1.2.1.0, value=EID }</li>
     *   <li>BasicConstraints: CA:FALSE (말단 엔티티)</li>
     *   <li>KeyUsage: digitalSignature (서명 전용)</li>
     *   <li>AuthorityKeyIdentifier: EUM CA 의 SKI → 체인 연결</li>
     * </ul>
     *
     * <h4>EID SubjectAltName 필요성</h4>
     * <p>SM-DP+ 는 AuthenticateClient 처리 시 eUICC 인증서의 SubjectAltName 에서
     * EID 를 추출해 등록된 EID 와 일치 여부를 확인한다 (섹션 3.1.2 step 16).</p>
     *
     * @param euiccPublicKey 인증서에 포함할 eUICC 의 EC 공개키 (PK.EUICC.ECDSA)
     * @param eid            32자리 hex EID (예: "89049032123451234512345678901234")
     * @return EUM 이 서명한 eUICC X.509 v3 인증서 (CERT.EUICC.ECDSA)
     * @throws IllegalArgumentException eid 가 null 이거나 비어있는 경우
     */
    public X509Certificate issueEuiccCertificate(PublicKey euiccPublicKey, String eid) {
        if (eid == null || eid.isBlank()) {
            throw new IllegalArgumentException("EID must not be null or blank");
        }
        if (euiccPublicKey == null) {
            throw new IllegalArgumentException("eUICC public key must not be null");
        }

        log.debug("Issuing eUICC certificate. eid={}", eid);

        try {
            // ── 유효기간 ─────────────────────────────────────────────────
            Instant now    = Instant.now();
            Date notBefore = Date.from(now);
            Date notAfter  = Date.from(now.plus(euiccValidityDays, ChronoUnit.DAYS));

            // ── Subject DN: CN=<EID> ─────────────────────────────────────
            // SGP.22 섹션 4.5.2: eUICC 인증서 Subject 에 EID 포함
            X500Name euiccDN      = new X500Name("CN=" + eid);
            X500Name issuerDN     = new X500Name(EUM_SUBJECT_DN);
            BigInteger serialNumber = new BigInteger(128, new SecureRandom());

            // ── 인증서 빌더 ───────────────────────────────────────────────
            X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    issuerDN,
                    serialNumber,
                    notBefore,
                    notAfter,
                    euiccDN,
                    euiccPublicKey
            );

            JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

            // ── SubjectKeyIdentifier ─────────────────────────────────────
            certBuilder.addExtension(
                    Extension.subjectKeyIdentifier,
                    false,
                    extUtils.createSubjectKeyIdentifier(euiccPublicKey)
            );

            // ── AuthorityKeyIdentifier: EUM CA 의 SKI ────────────────────
            // 체인 검증 시 발급자(EUM CA)를 식별하는 근거
            certBuilder.addExtension(
                    Extension.authorityKeyIdentifier,
                    false,
                    extUtils.createAuthorityKeyIdentifier(certificate)
            );

            // ── BasicConstraints: CA:FALSE (말단 엔티티) ─────────────────
            certBuilder.addExtension(
                    Extension.basicConstraints,
                    true,
                    new BasicConstraints(false)
            );

            // ── KeyUsage: digitalSignature 전용 ─────────────────────────
            // eUICC 는 서명 생성(euiccSignature1, euiccSignature2)만 수행
            certBuilder.addExtension(
                    Extension.keyUsage,
                    true,
                    new KeyUsage(KeyUsage.digitalSignature)
            );

            // ── SubjectAltName: OtherName { OID=id-euicc-eid, value=EID } ──
            // SGP.29: EID 는 UTF8String 으로 인코딩
            addEidSubjectAltName(certBuilder, eid);

            // ── EUM CA 개인키로 서명 ─────────────────────────────────────
            ContentSigner signer = new JcaContentSignerBuilder(SIGNING_ALGORITHM)
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(keyPair.getPrivate());

            X509Certificate euiccCert = new JcaX509CertificateConverter()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .getCertificate(certBuilder.build(signer));

            log.info("eUICC certificate issued by EUM. eid={}, serial={}",
                    eid, serialNumber.toString(16).toUpperCase());
            return euiccCert;

        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 not available for SKI computation", e);
        } catch (OperatorCreationException e) {
            throw new IllegalStateException("Failed to create content signer with EUM private key", e);
        } catch (CertificateException e) {
            throw new IllegalStateException("Failed to convert eUICC certificate", e);
        } catch (Exception e) {
            throw new RuntimeException("Unexpected error during eUICC certificate issuance", e);
        }
    }

    // ── Getter ────────────────────────────────────────────────────────────────

    /**
     * CI 가 서명한 EUM CA 인증서 (CERT.EUM.ECDSA).
     * eUICC ECASD 탑재용 및 SM-DP+ 체인 검증용.
     */
    public X509Certificate getCertificate() {
        return certificate;
    }

    /** EUM CA 공개키 */
    public PublicKey getPublicKey() {
        return keyPair.getPublic();
    }

    /**
     * EUM CA 의 SubjectKeyIdentifier (20바이트).
     * eUICC 인증서의 AuthorityKeyIdentifier 와 일치해야 체인이 성립한다.
     */
    public byte[] getSubjectKeyIdentifier() {
        return subjectKeyIdentifier.clone(); // 방어적 복사
    }

    // ── 내부 헬퍼 ─────────────────────────────────────────────────────────────

    /**
     * eUICC 인증서 빌더에 EID 를 담은 SubjectAltName 확장을 추가한다.
     *
     * <h4>ASN.1 인코딩 구조</h4>
     * <pre>
     * SubjectAltName EXTENSION ::= {
     *   SYNTAX         GeneralNames
     *   IDENTIFIED BY  id-ce-subjectAltName
     * }
     *
     * GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
     *
     * GeneralName ::= CHOICE {
     *   otherName  [0] OtherName,
     *   ...
     * }
     *
     * OtherName ::= SEQUENCE {
     *   type-id    OBJECT IDENTIFIER,   -- 2.23.146.1.2.1.0 (id-euicc-eid)
     *   value      [0] EXPLICIT ANY     -- UTF8String(EID)
     * }
     * </pre>
     *
     * @param certBuilder EID SAN 을 추가할 인증서 빌더
     * @param eid         32자리 hex EID 문자열
     */
    private void addEidSubjectAltName(X509v3CertificateBuilder certBuilder,
                                      String eid) throws Exception {
        // OtherName value: [0] EXPLICIT UTF8String(EID)
        org.bouncycastle.asn1.DERUTF8String eidValue =
                new org.bouncycastle.asn1.DERUTF8String(eid);

        // [0] EXPLICIT 태깅
        org.bouncycastle.asn1.DERTaggedObject taggedValue =
                new org.bouncycastle.asn1.DERTaggedObject(true, 0, eidValue);

        // OtherName SEQUENCE { OID, [0] value }
        ASN1EncodableVector otherNameVec = new ASN1EncodableVector();
        otherNameVec.add(EID_OID);
        otherNameVec.add(taggedValue);
        DERSequence otherName = new DERSequence(otherNameVec);

        // GeneralName: [0] OtherName (IMPLICIT 태깅 번호 0)
        org.bouncycastle.asn1.DERTaggedObject generalName =
                new org.bouncycastle.asn1.DERTaggedObject(false, 0, otherName);

        // GeneralNames SEQUENCE
        ASN1EncodableVector generalNamesVec = new ASN1EncodableVector();
        generalNamesVec.add(generalName);
        DERSequence generalNames = new DERSequence(generalNamesVec);

        // SubjectAltName Extension 추가 (non-critical)
        certBuilder.addExtension(
                Extension.subjectAlternativeName,
                false,
                generalNames.getEncoded()
        );
    }
}
