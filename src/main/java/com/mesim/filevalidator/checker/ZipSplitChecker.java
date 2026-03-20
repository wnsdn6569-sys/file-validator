package com.mesim.filevalidator.checker;

import com.mesim.filevalidator.model.ValidationResult;
import com.mesim.filevalidator.model.ZipValidationResult;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.IOException;

/**
 * ZIP 파일 분할 여부 체커.
 *
 * <p>EOCD의 diskNumber, 파서가 설정한 splitType, 파일 확장자를 종합하여
 * 분할 여부(isSplit)와 분할 형식(7Z_SPLIT / ZIP_SPLIT)을 판별한다.</p>
 *
 * <p>실제 판별 로직은 {@link ZipCheckerUtils#resolveSplitType}에 위임한다.</p>
 */
public class ZipSplitChecker implements Checker {

    private static final Logger logger = LogManager.getLogger(ZipSplitChecker.class);

    /**
     * ZipValidationResult의 diskNumber, splitType, extension을 분석하여
     * 분할 여부(isSplit)와 분할 형식(splitType)을 설정한다.
     *
     * @param result 파서가 파싱한 ZIP 검증 결과 객체
     * @return 분할 여부가 설정된 결과 객체
     */
    @Override
    public ValidationResult check(ValidationResult result) throws IOException {
        ZipValidationResult zipResult = (ZipValidationResult) result;
        String fileName = zipResult.getFileName();
        int diskNumber = zipResult.getDiskNumber();
        String splitType = zipResult.getSplitType();
        String extension = zipResult.getExtension();

        logger.info("[{}] 분할 파일 체크 시작", fileName);
        logger.debug("[{}] Disk Number: {}", fileName, diskNumber);
        logger.debug("[{}] Split Type: {}", fileName, splitType);
        logger.debug("[{}] Extension: {}", fileName, extension);

        // 분할 여부 판별 및 splitType 세팅
        String resolvedSplitType = ZipCheckerUtils.resolveSplitType(diskNumber, splitType, extension);
        boolean isSplit = resolvedSplitType != null;
        zipResult.setSplit(isSplit);
        zipResult.setSplitType(resolvedSplitType);

        if (isSplit) {
            if ("7Z_SPLIT".equals(resolvedSplitType)) {
                logger.info("[{}] 7z 분할 ZIP 감지 (확장자: {})", fileName, extension);
            } else {
                logger.info("[{}] WinZip 분할 ZIP 감지 (Disk Number: {})", fileName, diskNumber);
            }
        } else {
            logger.info("[{}] 단일 ZIP 파일", fileName);
        }

        return zipResult;
    }
}
