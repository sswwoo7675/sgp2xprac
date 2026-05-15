package com.euicc.simulator.pki;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.security.*;
import java.security.spec.ECGenParameterSpec;

/**
 * SGP.22 에서 요구하는 ECDSA 암호화 연산을 담당하는 서비스.
 *
 * <h3>SGP.22 스펙 근거</h3>
 * <ul>
 *   <li>섹션 2.6.5 "Key Length and Hashing Functions":
 *       ECC P-256 (secp256r1) + SHA-256 조합 사용 의무화</li>
 *   <li>섹션 2.6.7 "Elliptic Curves Algorithms":
 *       모든 ECDSA 서명은 SHA256withECDSA 알고리즘 사용</li>
 *   <li>섹션 4.5.1 "Cryptographic Keys":
 *       eUICC, SM-DP+, SM-DS 모두 P-256 키쌍 사용</li>
 * </ul>
 *
 * <h3>책임 범위</h3>
 * <ul>
 *   <li>P-256 키쌍 생성</li>
 *   <li>DER 인코딩 ECDSA 서명 생성</li>
 *   <li>ECDSA 서명 검증</li>
 *   <li>공개키에서 SubjectKeyIdentifier(SKI) 추출</li>
 * </ul>
 *
 * <p>이 클래스는 상태를 갖지 않는 순수 유틸 서비스다. 키 자체의 저장은
 * {@code EcasdKeyStore} 가 담당한다.</p>
 */
@Service
public class EcdsaCryptoService {

    private static final Logger log = LoggerFactory.getLogger(EcdsaCryptoService.class);

    /**
     * SGP.22 섹션 2.6.5에서 지정한 타원 곡선 이름.
     * secp256r1 = P-256 = prime256v1 (모두 같은 곡선, 표기만 다름)
     * NIST 기준 128-bit 보안 강도, 2031년 이후에도 유효.
     */
    private static final String CURVE_NAME = "secp256r1";

    /**
     * SGP.22 섹션 2.6.7에서 지정한 서명 알고리즘.
     * SHA-256 해시 후 ECDSA 서명 생성.
     */
    private static final String SIGNATURE_ALGORITHM = "SHA256withECDSA";

    // ── 키쌍 생성 ─────────────────────────────────────────────────────────────

    /**
     * SGP.22 P-256 (secp256r1) 키쌍을 생성한다.
     *
     * <p>생성된 키쌍의 용도별 사용처:</p>
     * <ul>
     *   <li>CI Root CA    : 루트 인증서 자체 서명, EUM 인증서 서명</li>
     *   <li>EUM CA        : eUICC 인증서 서명</li>
     *   <li>eUICC         : CERT.EUICC.ECDSA, SK.EUICC.ECDSA — 상호 인증 서명</li>
     *   <li>SM-DP+        : CERT.DPauth.ECDSA, CERT.DPpb.ECDSA</li>
     *   <li>SM-DS         : CERT.DSauth.ECDSA</li>
     * </ul>
     *
     * @return P-256 KeyPair (PrivateKey: ECPrivateKey, PublicKey: ECPublicKey)
     * @throws RuntimeException 키 생성 실패 시 (정상 환경에서는 발생 안 함)
     */
    public KeyPair generateKeyPair() {
        try {
            // ECGenParameterSpec 으로 곡선 이름 지정
            // BC Provider 가 등록되어 있어야 secp256r1 을 인식함
            KeyPairGenerator generator = KeyPairGenerator.getInstance(
                    "EC",
                    BouncyCastleProvider.PROVIDER_NAME
            );

            // secp256r1 곡선 파라미터 적용
            ECGenParameterSpec ecSpec = new ECGenParameterSpec(CURVE_NAME);
            generator.initialize(ecSpec, new SecureRandom());

            KeyPair keyPair = generator.generateKeyPair();
            log.debug("Generated EC key pair. curve={}, publicKey={}",
                    CURVE_NAME, abbreviate(keyPair.getPublic().getEncoded()));
            return keyPair;

        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            // BC Provider 가 등록되지 않은 경우 발생 → BouncyCastleConfig 확인 필요
            throw new IllegalStateException(
                    "EC key generation failed: BouncyCastle provider not registered", e);
        } catch (InvalidAlgorithmParameterException e) {
            // 곡선 이름이 잘못된 경우 발생 → CURVE_NAME 상수 확인
            throw new IllegalStateException(
                    "EC key generation failed: invalid curve parameter: " + CURVE_NAME, e);
        }
    }

    // ── 서명 생성 ─────────────────────────────────────────────────────────────

    /**
     * 주어진 데이터에 대해 DER 인코딩된 ECDSA 서명을 생성한다.
     *
     * <h4>SGP.22 서명 적용 대상</h4>
     * <ul>
     *   <li>eUICC → serverSigned1 서명 → euiccSignature1 (섹션 3.1.2 step 13)</li>
     *   <li>eUICC → euiccSigned2 서명 → euiccSignature2 (섹션 3.1.3 PrepareDownload)</li>
     *   <li>SM-DP+ → serverSigned1 서명 → serverSignature1 (섹션 3.1.2 step 8)</li>
     *   <li>인증서 서명 (CI → EUM, EUM → eUICC)</li>
     * </ul>
     *
     * <h4>DER 인코딩</h4>
     * <p>ECDSA 서명은 (r, s) 두 정수의 쌍이다. DER 인코딩은 이를
     * {@code SEQUENCE { INTEGER r, INTEGER s }} 형태로 직렬화한다.
     * SGP.22 스펙의 서명 필드는 모두 DER 인코딩을 사용한다.</p>
     *
     * @param data       서명할 원본 데이터 (해시 이전의 raw 바이트)
     * @param privateKey 서명에 사용할 EC 개인키 (SK.EUICC.ECDSA 등)
     * @return DER 인코딩된 ECDSA 서명 바이트 배열
     * @throws IllegalArgumentException data 또는 privateKey 가 null 인 경우
     * @throws RuntimeException         서명 연산 실패 시
     */
    public byte[] sign(byte[] data, PrivateKey privateKey) {
        if (data == null) throw new IllegalArgumentException("data must not be null");
        if (privateKey == null) throw new IllegalArgumentException("privateKey must not be null");

        try {
            // SHA256withECDSA: 내부적으로 SHA-256 해시 후 ECDSA 서명
            // → 호출자가 직접 해시할 필요 없음
            Signature signer = Signature.getInstance(
                    SIGNATURE_ALGORITHM,
                    BouncyCastleProvider.PROVIDER_NAME
            );
            signer.initSign(privateKey, new SecureRandom());
            signer.update(data);

            byte[] signature = signer.sign(); // DER 인코딩 자동 적용
            log.debug("ECDSA signature created. dataLen={}, sigLen={}", data.length, signature.length);
            return signature;

        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new IllegalStateException("Signature algorithm not available: " + SIGNATURE_ALGORITHM, e);
        } catch (InvalidKeyException e) {
            throw new IllegalArgumentException("Invalid private key for ECDSA signing", e);
        } catch (SignatureException e) {
            throw new RuntimeException("ECDSA signing operation failed", e);
        }
    }

    // ── 서명 검증 ─────────────────────────────────────────────────────────────

    /**
     * DER 인코딩된 ECDSA 서명을 검증한다.
     *
     * <h4>SGP.22 검증 적용 대상</h4>
     * <ul>
     *   <li>eUICC → serverSignature1 검증 (섹션 3.1.2 step 12)</li>
     *   <li>SM-DP+ → euiccSignature1 검증 (섹션 3.1.2 step 16)</li>
     *   <li>eUICC → smdpSignature2 검증 (섹션 5.7.5 PrepareDownload)</li>
     *   <li>인증서 체인 검증 (발급자 공개키로 서명 확인)</li>
     * </ul>
     *
     * @param data      서명 생성 시 사용된 원본 데이터
     * @param signature DER 인코딩된 ECDSA 서명 바이트 배열
     * @param publicKey 서명 검증에 사용할 EC 공개키 (PK.EUICC.ECDSA 등)
     * @return 서명이 유효하면 {@code true}, 아니면 {@code false}
     * @throws IllegalArgumentException 입력값이 null 인 경우
     */
    public boolean verify(byte[] data, byte[] signature, PublicKey publicKey) {
        if (data == null) throw new IllegalArgumentException("data must not be null");
        if (signature == null) throw new IllegalArgumentException("signature must not be null");
        if (publicKey == null) throw new IllegalArgumentException("publicKey must not be null");

        try {
            Signature verifier = Signature.getInstance(
                    SIGNATURE_ALGORITHM,
                    BouncyCastleProvider.PROVIDER_NAME
            );
            verifier.initVerify(publicKey);
            verifier.update(data);

            boolean valid = verifier.verify(signature);
            log.debug("ECDSA signature verification result. valid={}, dataLen={}", valid, data.length);
            return valid;

        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new IllegalStateException("Signature algorithm not available: " + SIGNATURE_ALGORITHM, e);
        } catch (InvalidKeyException e) {
            throw new IllegalArgumentException("Invalid public key for ECDSA verification", e);
        } catch (SignatureException e) {
            // 서명 형식 자체가 잘못된 경우 (DER 파싱 실패 등) → false 반환
            log.warn("ECDSA signature verification failed with exception: {}", e.getMessage());
            return false;
        }
    }

    // ── SubjectKeyIdentifier 추출 ─────────────────────────────────────────────

    /**
     * EC 공개키에서 SubjectKeyIdentifier(SKI)를 추출한다.
     *
     * <h4>SKI 용도 (SGP.22)</h4>
     * <ul>
     *   <li>인증서 체인 연결: 발급자 인증서의 SKI = 피발급자 인증서의 AuthorityKeyIdentifier</li>
     *   <li>euiccCiPKIdListForSigning: eUICC 가 지원하는 CI 공개키 ID 목록 (섹션 4.5.2)</li>
     *   <li>euiccCiPKIdToBeUsed: SM-DP+ 가 선택한 CI 공개키 ID (섹션 3.1.2 step 8)</li>
     * </ul>
     *
     * <h4>계산 방식 (RFC 5280 섹션 4.2.1.2)</h4>
     * <p>공개키의 SubjectPublicKeyInfo 에서 BIT STRING 부분(실제 키 바이트)을
     * SHA-1 해시한 20바이트 값을 SKI로 사용한다.</p>
     *
     * @param publicKey SKI 를 추출할 EC 공개키
     * @return 20바이트 SHA-1 해시값 (SKI)
     * @throws IllegalArgumentException publicKey 가 null 인 경우
     * @throws RuntimeException         SHA-1 알고리즘 없음 (정상 환경에서는 발생 안 함)
     */
    public byte[] extractSubjectKeyIdentifier(PublicKey publicKey) {
        if (publicKey == null) throw new IllegalArgumentException("publicKey must not be null");

        try {
            // SubjectPublicKeyInfo ASN.1 구조에서 실제 공개키 비트를 추출
            // getEncoded() 는 DER 인코딩된 SubjectPublicKeyInfo 반환
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());

            // BIT STRING 부분의 실제 바이트 (EC Point, 압축/비압축)
            byte[] keyBytes = spki.getPublicKeyData().getBytes();

            // RFC 5280: SHA-1(publicKeyBitString) → 20바이트 SKI
            // SHA-1을 사용하는 이유: RFC 5280 표준 방식이기 때문
            // 보안 목적이 아닌 식별 목적이므로 SHA-1 사용 허용
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] ski = sha1.digest(keyBytes);

            log.debug("SubjectKeyIdentifier extracted. ski={}", bytesToHex(ski));
            return ski;

        } catch (NoSuchAlgorithmException e) {
            // SHA-1은 JDK 기본 제공 → 정상 환경에서 발생 불가
            throw new IllegalStateException("SHA-1 algorithm not available", e);
        }
    }

    // ── 내부 유틸 ─────────────────────────────────────────────────────────────

    /**
     * 바이트 배열을 대문자 hex 문자열로 변환한다 (로깅용).
     *
     * @param bytes 변환할 바이트 배열
     * @return 대문자 hex 문자열 (예: "3A4F...")
     */
    public static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    /**
     * 바이트 배열을 로그용으로 앞 8바이트만 hex 로 축약한다.
     *
     * @param bytes 축약할 바이트 배열
     * @return "AABBCCDD...(len=N)" 형태 문자열
     */
    private static String abbreviate(byte[] bytes) {
        if (bytes == null) return "null";
        int show = Math.min(8, bytes.length);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < show; i++) {
            sb.append(String.format("%02X", bytes[i]));
        }
        sb.append("...(len=").append(bytes.length).append(")");
        return sb.toString();
    }
}
