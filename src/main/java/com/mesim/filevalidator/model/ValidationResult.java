package com.mesim.filevalidator.model;

/**
 * 파일 검증 결과 공통 인터페이스.
 * 형식별 검증 결과(ZipValidationResult 등)는 이 인터페이스를 구현한다.
 * Checker가 형식에 관계없이 결과 객체를 다룰 수 있도록 추상화한다.
 */
public interface ValidationResult {

    /**
     * 파일 손상 여부를 반환한다.
     * @return null: 미체크, true: 손상됨, false: 정상
     */
    Boolean isCorrupted();

}
