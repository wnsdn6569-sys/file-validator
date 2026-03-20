package com.mesim.filevalidator.api;

/**
 * 파일별 비밀번호를 제공하는 함수형 인터페이스.
 * 라이브러리 모드에서 호출자가 파일명과 시도 횟수에 따라 비밀번호를 반환한다.
 * null 또는 빈 문자열 반환 시 해당 파일의 CRC 검사를 스킵한다.
 *
 * <p>사용 예시:
 * <pre>
 * // 모든 파일에 동일한 비밀번호
 * PasswordProvider provider = (fileName, attempt) -> "mypassword";
 *
 * // 파일별 비밀번호 (1회만 시도, 틀리면 스킵)
 * PasswordProvider provider = (fileName, attempt) -> attempt > 1 ? null : passwordMap.get(fileName);
 * </pre>
 */
@FunctionalInterface
public interface PasswordProvider {

    /**
     * 주어진 파일에 대한 비밀번호를 반환한다.
     * @param fileName 비밀번호가 필요한 파일명
     * @param attempt  시도 횟수 (1부터 시작, 비밀번호가 틀릴 때마다 증가)
     * @return 비밀번호 문자열, 또는 null/빈 문자열 (CRC 검사 스킵)
     */
    String getPassword(String fileName, int attempt);
}
