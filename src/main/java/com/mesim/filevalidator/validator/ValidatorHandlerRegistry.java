package com.mesim.filevalidator.validator;

import com.mesim.filevalidator.config.AppConfig;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 파일 형식별 ValidatorHandler를 관리하는 레지스트리.
 * 새로운 형식 지원 시 register()로 핸들러를 추가하면 ValidatorApp이 자동으로 인식한다.
 *
 * <pre>
 * // RAR 지원 추가 예시
 * registry.register(new RarValidatorHandler());
 * </pre>
 */
public class ValidatorHandlerRegistry {

    private static final Logger log = LogManager.getLogger(ValidatorHandlerRegistry.class);

    private final List<ValidatorHandler> handlers = new ArrayList<>();
    private final int threads;

    /**
     * 스레드 수를 지정하여 레지스트리를 생성한다.
     * @param threads 병렬 처리 스레드 수
     */
    public ValidatorHandlerRegistry(int threads) {
        this.threads = threads;
    }

    /**
     * 기본 스레드 수(CPU 코어 수)로 레지스트리를 생성한다.
     */
    public ValidatorHandlerRegistry() {
        this(AppConfig.DEFAULT_THREADS);
    }

    /**
     * 새로운 핸들러를 등록한다.
     * @param handler 등록할 ValidatorHandler 구현체
     */
    public void register(ValidatorHandler handler) {
        handlers.add(handler);
    }

    /**
     * 파일에 맞는 핸들러를 찾아 반환한다.
     * @param file 검증 대상 파일
     * @return 처리 가능한 핸들러, 없으면 null
     */
    public ValidatorHandler find(File file) {
        for (ValidatorHandler handler : handlers) {
            if (handler.supports(file)) {
                log.debug("[{}] 처리 가능한 핸들러 찾음: {}", file.getName(), handler.getClass().getSimpleName());
                return handler;
            }
        }
        log.debug("[{}] 처리 가능한 핸들러 없음 (지원하지 않는 파일 형식)", file.getName());
        return null;
    }

    /**
     * 등록된 모든 핸들러를 반환한다.
     * @return 등록된 핸들러 목록 (수정 불가)
     */
    public List<ValidatorHandler> getHandlers() {
        return Collections.unmodifiableList(handlers);
    }

    /**
     * 등록된 핸들러 중 하나라도 해당 체커가 활성화되어 있는지 확인한다.
     * ValidatorApp이 check 비활성화 시 전체 exit code를 UNCHECKED로 올릴 때 사용한다.
     * @param checker 확인할 체커 키 (AppConfig.CHECKER_*)
     * @return 하나 이상의 핸들러에서 활성화되어 있으면 true
     */
    public boolean isCheckerActive(String checker) {
        for (ValidatorHandler handler : handlers) {
            if (handler.hasChecker(checker)) return true;
        }
        return false;
    }

    /**
     * 병렬 처리 스레드 수를 반환한다.
     * @return 스레드 수
     */
    public int getThreads() {
        return threads;
    }
}
