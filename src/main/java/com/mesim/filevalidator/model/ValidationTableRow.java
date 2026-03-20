package com.mesim.filevalidator.model;

/**
 * 최종 결과 테이블의 행 하나를 담는 DTO.
 * Boolean 필드가 null이면 해당 검사가 수행되지 않은 것이다 (결과 표시: -).
 */
public class ValidationTableRow {

    public final String  fileName;
    public final Boolean encrypted;   // null = 미검사(-), true = 암호화, false = 비암호화
    public final Boolean split;       // null = 미검사(-), true = 분할, false = 단일
    public final Boolean corrupted;   // null = 미검사(-) — crcSkipped 포함, true = 손상, false = 정상
    public final boolean error;       // true = 파싱/처리 실패 (ERROR)

    public ValidationTableRow(String fileName, Boolean encrypted, Boolean split, Boolean corrupted, boolean error) {
        this.fileName  = fileName;
        this.encrypted = encrypted;
        this.split     = split;
        this.corrupted = corrupted;
        this.error     = error;
    }

    /**
     * 검증 성공한 결과로부터 테이블 행을 생성한다.
     * crcSkipped 시 isCorrupted()가 null을 반환하므로 손상 검사 미수행으로 처리된다.
     *
     * @param r 체커 체인 실행 후 최종 검증 결과
     * @return 테이블 행 객체
     */
    public static ValidationTableRow fromResult(ZipValidationResult r) {
        return new ValidationTableRow(
                r.getFileName(),
                r.isEncrypted(),
                r.isSplit(),
                r.isCorrupted(),   // crcSkipped 시 null 유지
                false
        );
    }

    /**
     * 파싱/처리 실패 시 error=true인 테이블 행을 생성한다.
     * 모든 검사 결과 필드는 null(미검사)로 설정된다.
     *
     * @param fileName 실패한 파일명
     * @return error 행 객체
     */
    public static ValidationTableRow error(String fileName) {
        return new ValidationTableRow(fileName, null, null, null, true);
    }
}
