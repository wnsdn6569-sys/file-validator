package com.mesim.filevalidator.checker;

import com.mesim.filevalidator.model.ValidationResult;
import com.mesim.filevalidator.model.ZipValidationResult;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.IOException;

/**
 * ZIP 파일 암호화 여부 및 암호화 방식 체커.
 *
 * <p>로컬 파일 헤더의 General Purpose Bit Flag(비트 0)와 Compression Method(99=AES)를 분석하여
 * 암호화 여부와 방식(ZipCrypto / WinZip AES / Strong Encryption)을 판별한다.</p>
 *
 * <p>실제 판별 로직은 {@link ZipCheckerUtils#isEncryptedByRawFlags}에 위임한다.</p>
 */
public class ZipEncryptionChecker implements Checker {

    private static final Logger logger = LogManager.getLogger(ZipEncryptionChecker.class);


    /**
     * ZipValidationResult의 General Purpose Bit Flag와 Compression Method를 분석하여
     * 암호화 여부(isEncrypted)를 설정한다.
     *
     * @param result 파서가 파싱한 ZIP 검증 결과 객체
     * @return 암호화 여부가 설정된 결과 객체
     */
    @Override
    public ValidationResult check(ValidationResult result) throws IOException {
        ZipValidationResult zipResult = (ZipValidationResult) result;
        String fileName = zipResult.getFileName();
        int flag = zipResult.getGeneralPurposeBitFlag();
        int compressionMethod = zipResult.getCompressionMethod();

        logger.info("[{}] 암호화 체크 시작", fileName);
        logger.debug("[{}] General Purpose Bit Flag: 0x{} ({})",
                    fileName, String.format("%04X", flag), Integer.toBinaryString(flag));
        logger.debug("[{}] Compression Method: {}", fileName, compressionMethod);

        boolean isEncrypted = ZipCheckerUtils.isEncryptedByRawFlags(flag, compressionMethod);
        zipResult.setEncrypted(isEncrypted);

        if (isEncrypted) {
            String encryptionType = ZipCheckerUtils.determineEncryptionType(flag, compressionMethod);
            zipResult.setEncryptionType(encryptionType);
            logger.info("[{}] 암호화 감지: {}", fileName, encryptionType);
        } else {
            zipResult.setEncryptionType(null);
            logger.info("[{}] 암호화 없음 (평문 파일)", fileName);
        }

        return zipResult;
    }
}
