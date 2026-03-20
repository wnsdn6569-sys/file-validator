package com.mesim.filevalidator.config;

/**
 * 애플리케이션 설정 상수 모음.
 * config.properties의 키/값과 JVM 시스템 프로퍼티 키를 한 곳에서 관리한다.
 * 설정 키나 지원 값이 변경될 경우 이 파일만 수정하면 된다.
 */
public final class AppConfig {

    // 인스턴스 생성 방지
    private AppConfig() {}

    /** JAR 파일명 */
    public static final String JAR_NAME = "file-validator-1.0-SNAPSHOT.jar";

    /** JVM 시스템 프로퍼티 키 — validate.sh에서 -Dconfig.file=경로 형식으로 전달 */
    public static final String CONFIG_FILE_PROPERTY = "config.file";

    /** JVM 시스템 프로퍼티 키 — ERROR/CORRUPTED 파일 로그를 별도 저장할 디렉토리 경로 */
    public static final String ARCHIVE_DIR_PROPERTY = "archive.dir";

    /** config.properties 프로퍼티 키: 검증할 확장자 목록 */
    public static final String PROP_HANDLERS = "handlers";

    /** config.properties 프로퍼티 키: 검증할 기능 목록 */
    public static final String PROP_CHECKERS = "checkers";

    /** config.properties 프로퍼티 키: CRC 계산 시 사용할 버퍼 크기 (bytes) */
    public static final String PROP_BUFFER_SIZE = "buffer.size";

    /** buffer.size 미설정 시 사용할 기본값 (8KB) */
    public static final int DEFAULT_BUFFER_SIZE = 8192;

    /** config.properties 프로퍼티 키: 병렬 처리 스레드 수 */
    public static final String PROP_THREADS = "threads";

    /** threads 미설정 시 사용할 기본값 (CPU 코어 수) */
    public static final int DEFAULT_THREADS = Runtime.getRuntime().availableProcessors();

    // ===================== handlers 지원 값 =====================

    /** ZIP 형식 핸들러 */
    public static final String HANDLER_ZIP = "zip";


    // ===================== checkers 지원 값 =====================

    /** 암호화 확인 */
    public static final String CHECKER_ENC   = "enc";

    /** 분할 파일 확인 */
    public static final String CHECKER_SPLIT = "split";

    /** CRC 무결성 검사 */
    public static final String CHECKER_CHECK = "check";
}
