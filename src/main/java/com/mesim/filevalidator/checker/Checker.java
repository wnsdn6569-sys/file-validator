package com.mesim.filevalidator.checker;

import com.mesim.filevalidator.model.ValidationResult;

import java.io.IOException;

/**
 * 파일 검증 체커 인터페이스.
 * 각 체커는 이 인터페이스를 구현하여 특정 항목을 검증한다.
 * 형식별 체커(ZipEncryptionChecker 등)는 내부에서 구체 타입으로 캐스팅하여 사용한다.
 */
public interface Checker {

    /**
     * 검증 결과 객체를 받아 특정 항목을 검증하고 결과를 담아 반환한다.
     * @param result 파서가 파싱한 검증 결과 객체
     * @return 검증 결과가 담긴 객체
     * @throws IOException 검증 중 오류 발생 시 (비밀번호 오류는 WrongPasswordException)
     */
    ValidationResult check(ValidationResult result) throws IOException;
}
