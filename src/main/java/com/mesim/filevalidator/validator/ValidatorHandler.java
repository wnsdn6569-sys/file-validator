package com.mesim.filevalidator.validator;

import com.mesim.filevalidator.api.PasswordProvider;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 파일 형식별 검증 핸들러 인터페이스.
 * 새로운 압축 형식(RAR, 7Z 등)을 추가할 때 이 인터페이스를 구현하고
 * ValidatorHandlerRegistry에 등록하면 FileValidator가 자동으로 사용한다.
 */
public interface ValidatorHandler {

    /**
     * 이 핸들러가 해당 파일을 처리할 수 있는지 확인한다.
     * @param file 검증 대상 파일
     * @return 처리 가능 여부
     */
    boolean supports(File file);

    /**
     * 전체 파일 목록에서 이 핸들러가 처리할 파일을 골라 검증 단위(그룹)로 묶어 반환한다.
     * - 단일 파일이면 → [file] (크기 1)
     * - 분할 파일이면 → [firstPart, lastPart] (크기 2), ValidatorApp이 validateSplit()으로 전달
     *
     * 기본 구현은 supports()를 통과한 파일을 하나씩 단일 그룹으로 반환한다.
     * 분할 파일이 있는 핸들러는 이 메서드를 오버라이드해서 파트들을 하나의 그룹으로 묶는다.
     * @param allFiles 디렉토리에서 수집한 전체 파일 목록
     * @return 처리할 파일 그룹 목록
     */
    default List<List<File>> collectGroups(List<File> allFiles) {
        List<List<File>> groups = new ArrayList<>();
        for (File f : allFiles) {
            if (supports(f)) {
                groups.add(Collections.singletonList(f));
            }
        }
        return groups;
    }

    /**
     * 그룹이 비밀번호가 필요한 암호화 파일인지 빠르게 판별한다.
     * 헤더 일부만 읽어 암호화 여부를 확인하며, 판별 불가 시 false를 반환한다.
     * ValidatorApp이 비암호화 파일을 먼저 병렬 처리하고 암호화 파일을 나중에 순차 처리하기 위해 사용한다.
     * @param group collectGroups()가 반환한 파일 그룹
     * @return 비밀번호가 필요한 암호화 파일이면 true
     */
    default boolean needsPassword(List<File> group) {
        return false;
    }

    /**
     * 단일 파일 또는 분할 압축 파일을 검증하고 결과를 stdout에 출력한다.
     * @param file             검증할 파일
     * @param passwordProvider 파일별 비밀번호 공급자 (없으면 null)
     * @return 검증 결과 상태
     */
    ValidationStatus validate(File file, PasswordProvider passwordProvider);

    /**
     * 단일 비밀번호로 검증하는 편의 메서드.
     * @param file     검증할 파일
     * @param password 비밀번호 (없으면 null)
     * @return 검증 결과 상태
     */
    default ValidationStatus validate(File file, String password) {
        return validate(file, password != null ? (fn, attempt) -> password : null);
    }

    /**
     * 이 핸들러에 특정 체커가 활성화되어 있는지 확인한다.
     * ValidatorHandlerRegistry가 전역 checker 활성화 여부를 판단할 때 사용한다.
     * @param checker 확인할 체커 키 (AppConfig.CHECKER_*)
     * @return 활성화 여부 (기본 구현은 true — 서브클래스가 오버라이드)
     */
    default boolean hasChecker(String checker) {
        return true;
    }

    /**
     * 분할 파일 중 EOCD 파일과 첫 번째 파트가 분리된 경우의 검증 (7z 분할 방식).
     * 기본 구현은 UnsupportedOperationException을 던지며, 필요한 핸들러만 오버라이드한다.
     * @param lastPart         EOCD가 있는 마지막 파트
     * @param firstPart        로컬 파일 헤더가 있는 첫 번째 파트
     * @param passwordProvider 파일별 비밀번호 공급자 (없으면 null)
     * @return 검증 결과 상태
     */
    default ValidationStatus validateSplit(File lastPart, File firstPart, PasswordProvider passwordProvider) {
        throw new UnsupportedOperationException("분할 파일 검증 미지원: " + getClass().getSimpleName());
    }

    /**
     * 단일 비밀번호로 분할 파일을 검증하는 편의 메서드.
     * @param lastPart  EOCD가 있는 마지막 파트
     * @param firstPart 로컬 파일 헤더가 있는 첫 번째 파트
     * @param password  비밀번호 (없으면 null)
     * @return 검증 결과 상태
     */
    default ValidationStatus validateSplit(File lastPart, File firstPart, String password) {
        return validateSplit(lastPart, firstPart, password != null ? (fn, attempt) -> password : null);
    }
}
