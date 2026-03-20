package com.mesim.filevalidator.exception;

import java.io.IOException;

/**
 * 암호화된 ZIP 파일의 비밀번호가 틀렸을 때 발생하는 예외.
 * ZipCrcChecker → ZipParserUtils에서 throw하고,
 * ZipValidatorHandler에서 catch하여 재입력을 요청한다.
 * 다른 IOException과 구분하기 위해 별도 클래스로 분리했다.
 */
public class WrongPasswordException extends IOException {
    public WrongPasswordException(String message, Throwable cause) {
        super(message, cause);
    }
}
