package com.mesim.filevalidator.parser;

import java.io.IOException;

/**
 * 파일 파싱 인터페이스.
 * 모든 파서는 이 인터페이스를 구현해야 하며 확장 가능한 구조를 유지한다.
 */
public interface Parser<T> {

    /**
     * 파일을 파싱하여 검증 결과 객체를 반환한다.
     * @param filePath 검증할 파일 경로
     * @return 파싱된 raw 데이터가 담긴 결과 객체
     * @throws IOException 파일 읽기 오류 발생 시
     */
    T parse(String filePath) throws IOException;
}