package com.mesim.filevalidator;

import com.mesim.filevalidator.checker.ZipCrcChecker;
import com.mesim.filevalidator.checker.ZipEncryptionChecker;
import com.mesim.filevalidator.checker.ZipSplitChecker;
import com.mesim.filevalidator.config.AppConfig;
import com.mesim.filevalidator.exception.WrongPasswordException;
import com.mesim.filevalidator.model.ValidationResult;
import com.mesim.filevalidator.model.ZipValidationResult;
import com.mesim.filevalidator.parser.ZipParser;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.Console;
import java.io.File;
import java.io.IOException;
import java.util.*;

/**
 * 개발용 수동 실행 진입점.
 * ValidatorApp(CLI)과 달리 config.properties 없이 하드코딩된 경로로 직접 실행할 수 있다.
 * 운영에서는 사용하지 않으며, 개발/디버깅 시에만 사용한다.
 */
public class Main {

    private static final Logger logger = LogManager.getLogger(Main.class);

    /**
     * 폴더를 재귀 탐색하여 모든 파일(폴더 제외)을 수집한다.
     *
     * @param dir 탐색할 루트 폴더
     * @return 발견된 파일 목록 (순서 미보장)
     */
    private static List<File> collectAllZipFiles(File dir) {
        List<File> result = new ArrayList<>();
        File[] files = dir.listFiles();
        if (files == null) return result;

        for (File f : files) {
            if (f.isDirectory()) {
                result.addAll(collectAllZipFiles(f)); // 재귀
            } else {
                result.add(f);
            }
        }
        return result;
    }

    /**
     * 파싱 결과에 암호화/분할/CRC 체커를 순서대로 실행한다.
     * 암호화 파일이면 initialPassword를 먼저 시도하고, 틀리면 콘솔에서 재입력받는다.
     * 비밀번호 입력이 불가능하면(null) CRC 검사를 스킵한다.
     *
     * @param parsed          파서가 반환한 raw 파싱 결과
     * @param initialPassword 최초 시도할 비밀번호 (args로 받은 값, 없으면 null)
     * @return 체커 체인 실행 후 검증 결과
     */
    private static ZipValidationResult runCheckers(ZipValidationResult parsed, String initialPassword) throws IOException {
        ValidationResult result = new ZipEncryptionChecker().check(parsed);
        result = new ZipSplitChecker().check(result);

        if (!parsed.isActuallyEncrypted()) {
            // 비암호화: 비밀번호 없이 CRC 계산
            return (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);
        }

        // 암호화: initialPassword 먼저 시도 → 틀리면 콘솔 재입력
        int attempt = 1;
        while (true) {
            String pw = (attempt == 1) ? initialPassword : promptPassword(parsed.getFileName());
            if (pw == null) {
                logger.warn("[{}] 비밀번호 입력 불가, CRC 검사 스킵", parsed.getFileName());
                return (ZipValidationResult) result;
            }
            if (pw.isEmpty()) continue; // 엔터만 누름 → 재입력
            try {
                return (ZipValidationResult) new ZipCrcChecker(pw, AppConfig.DEFAULT_BUFFER_SIZE).check(result);
            } catch (WrongPasswordException e) {
                logger.warn("[{}] 비밀번호 오류, 재입력 요청", parsed.getFileName());
                attempt++;
            }
        }
    }

    /**
     * 터미널에서 비밀번호를 입력받는다.
     * Console이 있으면 에코 없이 입력, 없으면 null 반환 (CRC 스킵).
     *
     * @param fileName 프롬프트에 표시할 파일명
     * @return 입력된 비밀번호 문자열, 입력 불가 시 null
     */
    private static String promptPassword(String fileName) {
        Console console = System.console();
        if (console == null) return null; // IDE에서 실행 시 콘솔 없음 → 스킵
        char[] pw = console.readPassword("[%s] 비밀번호 입력: ", fileName);
        return pw != null ? new String(pw) : null;
    }

    public static void main(String[] args) {
        String targetPath = args.length > 0 ? args[0] : "/Users/junu/Desktop/doc/20260311_국방부_zip검증/TESTDATA";
        String password = args.length > 1 ? args[1] : null;

        File dir = new File(targetPath);
        if (!dir.exists() || !dir.isDirectory()) {
            logger.error("유효하지 않은 폴더 경로: {}", targetPath);
            return;
        }

        List<File> allFiles = collectAllZipFiles(dir);
        if (allFiles.isEmpty()) {
            logger.warn("폴더 내 파일 없음: {}", dir.getPath());
            return;
        }

        if (password != null) {
            logger.info("암호화 파일 비밀번호 설정됨");
        }

        // 7z 분할 그룹핑: name.zip.001 ~ name.zip.00N
        // key: "name.zip", value: 파트 파일 목록
        Map<String, List<File>> sevenZipGroups = new HashMap<>();
        for (File f : allFiles) {
            if (f.getName().matches(".*\\.zip\\.\\d+$")) {
                String baseName = f.getName().replaceAll("\\.\\d+$", ""); // name.zip
                sevenZipGroups.computeIfAbsent(baseName, k -> new ArrayList<>()).add(f);
            }
        }

        // 7z 분할 처리
        for (Map.Entry<String, List<File>> entry : sevenZipGroups.entrySet()) {
            List<File> parts = entry.getValue();
            parts.sort(Comparator.comparing(File::getName)); // 001, 002... 오름차순 정렬
            File firstPart = parts.get(0);                  // .zip.001 - 로컬 파일 헤더
            File lastPart  = parts.get(parts.size() - 1);  // .zip.00N - EOCD 위치

            logger.info("7z 분할 ZIP 감지: {} ({} 파트)", entry.getKey(), parts.size());
            try {
                ZipValidationResult parsed = new ZipParser().parse(lastPart.getPath(), firstPart.getPath());
                logger.info("{}", runCheckers(parsed, password));
            } catch (IOException e) {
                logger.error("7z 분할 ZIP 파싱 실패 [{}]: {}", entry.getKey(), e.getMessage());
            }
        }

        // 단일 ZIP / WinZip 분할 처리: .zip 으로 끝나는 파일
        // 7z 분할 세트에 속한 baseName은 제외 (이미 위에서 처리)
        // WinZip 분할(.z01~.zNN)은 파서가 .zip(마지막 파트)에서 내부적으로 처리
        for (File f : allFiles) {
            if (!f.getName().endsWith(".zip")) continue;
            if (sevenZipGroups.containsKey(f.getName())) continue; // 7z 분할 baseName 제외

            logger.info("ZIP 파일 감지: {}", f.getName());
            try {
                ZipValidationResult parsed = new ZipParser().parse(f.getPath());
                logger.info("{}", runCheckers(parsed, password));
            } catch (IOException e) {
                logger.error("ZIP 파싱 실패 [{}]: {}", f.getName(), e.getMessage());
            }
        }
    }
}
