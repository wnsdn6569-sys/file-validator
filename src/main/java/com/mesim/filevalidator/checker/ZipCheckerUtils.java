package com.mesim.filevalidator.checker;

/**
 * ZIP 체커 공통 유틸리티.
 *
 * <p>암호화 판별, 분할 형식 판별 등 여러 체커가 공유하는 로직을 정적 메서드로 제공한다.
 * 인스턴스 생성 불가 (유틸리티 클래스).</p>
 */
public final class ZipCheckerUtils {

    private ZipCheckerUtils() {}

    // ===================== 상수 =====================

    /** Data Descriptor 시그니처 (PK\x07\x08) */
    public static final byte[] DATA_DESCRIPTOR_SIG = {0x50, 0x4b, 0x07, 0x08};

    public static final int ENCRYPTION_FLAG        = 0x0001; // Bit 0: ZipCrypto 암호화
    public static final int STRONG_ENCRYPTION_FLAG = 0x0040; // Bit 6: Strong Encryption
    public static final int AES_METHOD             = 99;     // WinZip AES

    // ===================== Data Descriptor =====================

    /** raw 바이트 배열이 Data Descriptor 시그니처인지 확인한다. */
    public static boolean matchesDataDescriptorSig(byte[] sig) {
        return sig[0] == DATA_DESCRIPTOR_SIG[0] &&
               sig[1] == DATA_DESCRIPTOR_SIG[1] &&
               sig[2] == DATA_DESCRIPTOR_SIG[2] &&
               sig[3] == DATA_DESCRIPTOR_SIG[3];
    }

    // ===================== 암호화 =====================

    /** General Purpose Bit Flag와 Compression Method로 암호화 여부를 판별한다. */
    public static boolean isEncryptedByRawFlags(int flag, int method) {
        return (flag & ENCRYPTION_FLAG) != 0 || method == AES_METHOD;
    }

    /**
     * 암호화 방식 문자열을 반환한다.
     * 암호화되지 않은 파일이면 null을 반환한다.
     */
    public static String determineEncryptionType(int flag, int method) {
        if (!isEncryptedByRawFlags(flag, method)) return null;
        if (method == AES_METHOD)                 return "WinZip AES";
        if ((flag & STRONG_ENCRYPTION_FLAG) != 0) return "Strong Encryption";
        return "ZipCrypto";
    }

    // ===================== 분할 =====================

    /**
     * 분할 파일 형식을 판별하여 형식 문자열을 반환한다. 단일 파일이면 null을 반환한다.
     *
     * <p>판별 우선순위:</p>
     * <ol>
     *   <li>파서가 이미 splitType을 설정한 경우 (7Z_SPLIT / ZIP_SPLIT) → 그대로 사용</li>
     *   <li>EOCD의 diskNumber &gt; 0 → WinZip 분할 (ZIP_SPLIT)</li>
     *   <li>확장자가 .z01 등 → WinZip 분할 (ZIP_SPLIT)</li>
     *   <li>확장자가 .001 등 → 7-Zip 분할 (7Z_SPLIT)</li>
     * </ol>
     */
    public static String resolveSplitType(int diskNumber, String splitType, String extension) {
        if ("7Z_SPLIT".equals(splitType))                              return "7Z_SPLIT";
        if ("ZIP_SPLIT".equals(splitType))                             return "ZIP_SPLIT";
        if (diskNumber > 0)                                            return "ZIP_SPLIT";
        if (extension != null && extension.matches("\\.[zZ]\\d+"))    return "ZIP_SPLIT";
        if (extension != null && extension.matches("\\.\\d+"))         return "7Z_SPLIT";
        return null;
    }
}
