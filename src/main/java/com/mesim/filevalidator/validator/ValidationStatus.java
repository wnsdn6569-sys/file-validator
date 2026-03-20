package com.mesim.filevalidator.validator;

/**
 * 파일 검증 결과 상태 코드.
 * CLI 모드에서는 exitCode가 프로세스 종료 코드로 사용되며,
 * 라이브러리 모드에서는 호출자가 상태를 직접 처리할 수 있다.
 */
public enum ValidationStatus {

    /** 정상 — 설정된 검증이 모두 통과됨 */
    VALID(0),

    /** 오류 — 파일 없음, 파싱 실패, checker 의존성 위반 등 검증 자체가 불가한 경우 */
    ERROR(1),

    /** 손상 — 검증은 완료됐으나 CRC 불일치 */
    CORRUPTED(2),

    /** 통과 — 암호화 파일로 CRC 검증 불가, 나머지 검증은 통과 */
    PASS(3);

    private final int exitCode;

    ValidationStatus(int exitCode) {
        this.exitCode = exitCode;
    }

    public int getExitCode() {
        return exitCode;
    }

    public static ValidationStatus fromExitCode(int code) {
        for (ValidationStatus status : ValidationStatus.values()) {
            if (status.exitCode == code) return status;
        }
        throw new IllegalArgumentException("Unknown exit code: " + code);
    }
}
