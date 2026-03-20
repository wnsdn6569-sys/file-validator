package com.mesim.filevalidator.validator;

import com.mesim.filevalidator.api.PasswordProvider;
import com.mesim.filevalidator.config.AppConfig;
import com.mesim.filevalidator.logging.ThreadBufferingAppender;
import com.mesim.filevalidator.model.ValidationTableRow;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.AbstractMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ValidatorApp - 커맨드라인 파일 검증 프로그램
 *
 * Usage:
 *   java -jar file-validator.jar <path1> [path2] ...
 *
 * 출력 채널:
 *   stdout → log4j (ThreadBufferingAppender) → validate.sh가 파일로 리다이렉트
 *   stderr → 진행 상황 / 완료 → 터미널에 직접 출력
 *
 * Exit Codes:
 *   0 - 정상 (파일 손상 없음)
 *   1 - 오류 (파일 없음, 파싱 실패 등)
 *   2 - 파일 손상 감지 (CRC 불일치)
 *   3 - 통과 (암호화 파일 포함, CRC 미검증)
 */
public class ValidatorApp {

    private static final Logger log = LogManager.getLogger(ValidatorApp.class);

    // ===== 내부 타입 =====

    /**
     * 핸들러 + 파일 목록을 묶는 처리 단위.
     * 단일 파일이면 files.size()==1, 분할이면 [firstPart, lastPart].
     */
    static class FileGroup {
        final ValidatorHandler handler;
        final List<File> files;

        FileGroup(ValidatorHandler handler, List<File> files) {
            this.handler = handler;
            this.files   = files;
        }

        /** 대표 파일명 (단일이면 파일명, 분할이면 첫 번째 파트명). */
        String name() { return files.get(0).getName(); }

        /** 이 그룹을 검증하기 전에 비밀번호 입력이 필요한지 확인한다. */
        boolean needsPassword() { return handler.needsPassword(files); }

        /** 단일/분할 여부에 따라 적절한 검증 메서드를 호출한다. */
        ValidationStatus validate(PasswordProvider provider) {
            if (files.size() == 1) {
                return handler.validate(files.get(0), provider);
            }
            // 분할: files.get(0) = firstPart, files.get(1) = lastPart
            return handler.validateSplit(files.get(1), files.get(0), provider);
        }
    }

    /** 그룹 수집 결과 — 수집된 그룹 목록, 수집 중 발생한 에러 수, 현재 worst 상태. */
    private static class CollectionResult {
        final List<FileGroup> groups;
        final int errorCount;
        final ValidationStatus worst;

        CollectionResult(List<FileGroup> groups, int errorCount, ValidationStatus worst) {
            this.groups     = groups;
            this.errorCount = errorCount;
            this.worst      = worst;
        }
    }

    // ===== 진입점 =====

    public static void main(String[] args) {
        if (args.length == 0) {
            log.error("Usage: java -jar {} <path1> [path2] ...", AppConfig.JAR_NAME);
            System.exit(ValidationStatus.ERROR.getExitCode());
        }

        Properties               props      = loadConfig();
        List<ValidationTableRow> tableRows  = Collections.synchronizedList(new ArrayList<>());
        ValidatorHandlerRegistry registry   = buildRegistry(props, tableRows);
        CollectionResult         collection = collectGroups(args, registry);

        log.info("검증 대상 수집 완료: 총 {} 개 파일 (수집 오류: {} 개)", collection.groups.size(), collection.errorCount);

        if (collection.groups.isEmpty()) {
            printTable(tableRows);
            System.err.println("완료");
            System.exit(collection.worst.getExitCode());
        }

        AtomicInteger completed      = new AtomicInteger(0);
        AtomicInteger corruptedCount = new AtomicInteger(0);
        AtomicInteger passCount      = new AtomicInteger(0);
        AtomicInteger errorCount     = new AtomicInteger(collection.errorCount);
        ValidationStatus worst = collection.worst;

        // 전체 파일 병렬 처리 (암호화/비암호화 구분 없음)
        worst = worse(worst, runParallel(collection.groups, registry.getThreads(),
                completed, errorCount, corruptedCount, passCount, tableRows));

        printTable(tableRows);
        System.err.println("완료");

        // System.exit()은 main에서만 호출 — 라이브러리로 재사용 시 status를 직접 활용 가능
        System.exit(worst.getExitCode());
    }

    // ===== 그룹 수집 =====

    /**
     * 커맨드라인 인자(파일/폴더 경로 목록)를 순회하며 검증 대상 FileGroup을 수집한다.
     * 존재하지 않는 경로, 지원하지 않는 형식은 ERROR로 집계하고 나머지를 계속 처리한다.
     *
     * @param args     커맨드라인 인자 배열 (파일 또는 폴더 경로)
     * @param registry 지원 형식 핸들러 레지스트리
     * @return 수집된 그룹 목록, 에러 수, worst 상태를 담은 결과 객체
     */
    private static CollectionResult collectGroups(String[] args, ValidatorHandlerRegistry registry) {
        List<FileGroup> groups = new ArrayList<>();
        ValidationStatus worst = ValidationStatus.VALID;
        int errorCount = 0;

        for (String path : args) {
            File target = new File(path);
            if (!target.exists()) {
                log.error("File or directory not found: {}", path);
                worst = worse(worst, ValidationStatus.ERROR);
                errorCount++;
                continue;
            }

            if (target.isDirectory()) {
                List<FileGroup> dirGroups = collectGroupsFromDirectory(target, registry);
                if (dirGroups.isEmpty()) {
                    worst = worse(worst, ValidationStatus.ERROR);
                    errorCount++;
                } else {
                    groups.addAll(dirGroups);
                }
            } else {
                ValidatorHandler handler = registry.find(target);
                if (handler == null) {
                    log.error("Unsupported file format: {}", target.getName());
                    worst = worse(worst, ValidationStatus.ERROR);
                    errorCount++;
                } else {
                    groups.add(new FileGroup(handler, Collections.singletonList(target)));
                }
            }
        }

        return new CollectionResult(groups, errorCount, worst);
    }

    /**
     * 폴더 내 파일을 재귀 수집하여 각 핸들러에게 그룹핑을 위임하고 FileGroup 목록을 반환한다.
     * 지원하는 형식의 파일이 하나도 없으면 빈 목록을 반환한다.
     *
     * @param dir      검색할 폴더
     * @param registry 지원 형식 핸들러 레지스트리
     * @return 폴더 내 검증 대상 FileGroup 목록
     */
    private static List<FileGroup> collectGroupsFromDirectory(File dir, ValidatorHandlerRegistry registry) {
        List<File> allFiles = collectAllFiles(dir);
        if (allFiles.isEmpty()) {
            log.error("No files found in directory: {}", dir.getPath());
            return Collections.emptyList();
        }

        List<FileGroup> groups = new ArrayList<>();
        for (ValidatorHandler handler : registry.getHandlers()) {
            for (List<File> group : handler.collectGroups(allFiles)) {
                groups.add(new FileGroup(handler, group));
            }
        }

        if (groups.isEmpty()) {
            log.error("No supported files found in directory: {}", dir.getPath());
        }
        return groups;
    }

    /**
     * 폴더를 재귀 탐색하여 모든 파일(폴더 제외)을 수집한다.
     *
     * @param dir 탐색할 루트 폴더
     * @return 발견된 파일 목록 (순서 미보장)
     */
    private static List<File> collectAllFiles(File dir) {
        List<File> result = new ArrayList<>();
        File[] files = dir.listFiles();
        if (files == null) return result;

        for (File f : files) {
            if (f.isDirectory()) result.addAll(collectAllFiles(f));
            else                 result.add(f);
        }
        return result;
    }

    // ===== Phase 2: 병렬 처리 =====

    /**
     * 전체 파일 그룹을 고정 크기 스레드 풀로 병렬 검증한다.
     * 암호화/비암호화 구분 없이 단일 풀에서 처리한다.
     * 각 그룹의 결과를 recordResult()로 집계하고, 전체 worst 상태를 반환한다.
     * 스레드 인터럽트 또는 실행 예외 발생 시 ERROR로 집계하고 계속 진행한다.
     *
     * @param groups         검증할 FileGroup 목록
     * @param threads        스레드 풀 크기
     * @param completed      완료된 파일 수 카운터 (전체 누적)
     * @param errorCount     에러 파일 수 카운터
     * @param corruptedCount 손상 파일 수 카운터
     * @param passCount      통과(암호화 CRC 스킵) 파일 수 카운터
     * @param tableRows      최종 결과 테이블 행 수집 목록 (핸들러 미처리 예외 발생 시 error row 추가)
     * @return 이 배치에서의 worst ValidationStatus
     */
    private static ValidationStatus runParallel(List<FileGroup> groups, int threads,
                                                 AtomicInteger completed, AtomicInteger errorCount,
                                                 AtomicInteger corruptedCount, AtomicInteger passCount,
                                                 List<ValidationTableRow> tableRows) {
        log.info("병렬 검증 시작: {} 개 파일, 스레드 수: {}", groups.size(), threads);
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        List<Map.Entry<Future<ValidationStatus>, String>> futureEntries = new ArrayList<>();

        for (FileGroup group : groups) {
            Future<ValidationStatus> future = executor.submit(() -> {
                System.err.println("[→] " + group.name());
                ValidationStatus status = group.validate(null);
                recordResult(group.name(), status, completed, errorCount, corruptedCount, passCount);
                return status;
            });
            futureEntries.add(new AbstractMap.SimpleEntry<>(future, group.name()));
        }

        ValidationStatus worst = ValidationStatus.VALID;
        for (Map.Entry<Future<ValidationStatus>, String> entry : futureEntries) {
            try {
                worst = worse(worst, entry.getKey().get());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                log.error("검증 중단됨: {}", e.getMessage());
            } catch (ExecutionException e) {
                log.error("검증 중 오류 발생: {}", e.getCause().getMessage());
                worst = worse(worst, ValidationStatus.ERROR);
                errorCount.incrementAndGet();
                tableRows.add(ValidationTableRow.error(entry.getValue()));
            }
        }

        executor.shutdown();
        return worst;
    }

    // ===== 출력 =====

    /**
     * 파일 하나의 검증 결과를 카운터에 반영하고 터미널(stderr)에 진행 상황을 출력한다.
     *
     * @param name           출력할 파일명
     * @param status         검증 결과 상태
     * @param completed      완료 파일 수 카운터 (1 증가시킴)
     * @param errorCount     에러 파일 수 카운터 (ERROR 시 1 증가)
     * @param corruptedCount 손상 파일 수 카운터 (CORRUPTED 시 1 증가)
     * @param passCount      통과 파일 수 카운터 (PASS 시 1 증가)
     */
    private static void recordResult(String name, ValidationStatus status,
                                     AtomicInteger completed, AtomicInteger errorCount,
                                     AtomicInteger corruptedCount, AtomicInteger passCount) {
        int seq = completed.incrementAndGet();
        if (status == ValidationStatus.ERROR) {
            errorCount.incrementAndGet();
            System.err.println("[" + seq + "] [ERROR] " + name);
        } else if (status == ValidationStatus.CORRUPTED) {
            corruptedCount.incrementAndGet();
            System.err.println("[" + seq + "] [CORRUPTED] " + name);
        } else if (status == ValidationStatus.PASS) {
            passCount.incrementAndGet();
            System.err.println("[" + seq + "] [PASS] " + name);
        } else {
            System.err.println("[" + seq + "] [OK] " + name);
        }
    }

    /**
     * 검증 결과를 테이블 형식으로 stdout(로그파일)에 출력한다.
     * 터미널(stderr)에는 출력하지 않는다.
     */
    private static void printTable(List<ValidationTableRow> rows) {
        String ts = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));

        rows.sort(Comparator.comparing(r -> r.fileName));

        // 파일명 열 너비 (표시 너비 기준)
        int fnWidth = Math.max(
                rows.stream().mapToInt(r -> displayWidth(r.fileName)).max().orElse(6),
                displayWidth("파일명")
        );

        // 고정 열 너비 (표시 너비 기준)
        int noWidth  = Math.max(3, String.valueOf(rows.size()).length());
        int encWidth = displayWidth("암호화");   // 6
        int splWidth = displayWidth("분할");     // 4
        int crcWidth = displayWidth("손상");     // 4
        int errWidth = displayWidth("ERROR");    // 5

        String headerRow = tableRow(noWidth, fnWidth, encWidth, splWidth, crcWidth, errWidth,
                "No", "파일명", "암호화", "분할", "손상", "ERROR");
        int lineWidth = displayWidth(headerRow);
        String sep    = repeat('=', lineWidth);
        String midSep = repeat('-', lineWidth);

        StringBuilder sb = new StringBuilder();
        sb.append("\n");
        sb.append("[검증 결과 요약] ").append(ts).append("\n");
        sb.append(sep).append("\n");
        sb.append(headerRow).append("\n");
        sb.append(midSep).append("\n");

        for (int i = 0; i < rows.size(); i++) {
            ValidationTableRow r = rows.get(i);
            String enc = r.encrypted == null ? "-" : (r.encrypted ? "Y" : "N");
            String spl = r.split      == null ? "-" : (r.split      ? "Y" : "N");
            String crc = r.corrupted  == null ? "-" : (r.corrupted  ? "Y" : "N");
            String err = r.error ? "Y" : "N";
            sb.append(tableRow(noWidth, fnWidth, encWidth, splWidth, crcWidth, errWidth,
                    String.valueOf(i + 1), r.fileName, enc, spl, crc, err)).append("\n");
        }

        sb.append(sep).append("\n");

        int total     = rows.size();
        int okCount   = 0, passCount = 0, corruptedCount = 0, errorCount = 0;
        for (ValidationTableRow r : rows) {
            if (r.error)                                          errorCount++;
            else if (Boolean.TRUE.equals(r.corrupted))           corruptedCount++;
            else if (Boolean.TRUE.equals(r.encrypted) && r.corrupted == null) passCount++;
            else if (Boolean.FALSE.equals(r.corrupted))          okCount++;
        }
        sb.append(String.format(" 총 %d개 | OK: %d | PASS: %d | CORRUPTED: %d | ERROR: %d%n",
                total, okCount, passCount, corruptedCount, errorCount));
        sb.append(sep).append("\n");

        ThreadBufferingAppender.print(sb.toString());
    }

    /**
     * 테이블 한 행을 조립한다. 각 값은 열 너비(표시 너비 기준)에 맞게 가운데 정렬되며,
     * 파일명 열만 왼쪽 정렬한다.
     */
    private static String tableRow(int noW, int fnW, int encW, int splW, int crcW, int errW,
                                   String no, String fn, String enc, String spl, String crc, String err) {
        return " " + centerInWidth(no, noW) +
                " | " + padRightInWidth(fn, fnW) +
                " | " + centerInWidth(enc, encW) +
                " | " + centerInWidth(spl, splW) +
                " | " + centerInWidth(crc, crcW) +
                " | " + centerInWidth(err, errW) + " ";
    }

    /** Java 8 호환 문자 반복 유틸. String.repeat()은 Java 11+에서만 사용 가능하다. */
    private static String repeat(char c, int count) {
        if (count <= 0) return "";
        char[] chars = new char[count];
        Arrays.fill(chars, c);
        return new String(chars);
    }

    /**
     * 터미널 표시 너비를 반환한다.
     * 한글·CJK 문자는 2칸, 나머지는 1칸으로 계산한다.
     */
    private static int displayWidth(String s) {
        int w = 0;
        for (char c : s.toCharArray()) {
            w += (c >= '\uAC00' && c <= '\uD7AF') // 한글 음절
                 || (c >= '\u1100' && c <= '\u11FF') // 한글 자모
                 || (c >= '\u2E80' && c <= '\u9FFF') // CJK
                 || (c >= '\uF900' && c <= '\uFAFF') // CJK 호환
                 ? 2 : 1;
        }
        return w;
    }

    /** 문자열을 표시 너비 기준으로 가운데 정렬한다. */
    private static String centerInWidth(String s, int targetDW) {
        int dw = displayWidth(s);
        if (dw >= targetDW) return s;
        int pad = targetDW - dw;
        return repeat(' ', pad / 2) + s + repeat(' ', pad - pad / 2);
    }

    /** 문자열을 표시 너비 기준으로 오른쪽에 공백을 채워 왼쪽 정렬한다. */
    private static String padRightInWidth(String s, int targetDW) {
        int dw = displayWidth(s);
        if (dw >= targetDW) return s;
        return s + repeat(' ', targetDW - dw);
    }

    // ===== 레지스트리 설정 =====

    /**
     * config.properties의 handlers/checkers/bufferSize/threads 설정으로 핸들러 레지스트리를 구성한다.
     * 알 수 없는 handler/checker 값이 있으면 오류 종료한다.
     *
     * @param props 로드된 설정 파일
     * @return 구성된 ValidatorHandlerRegistry
     */
    private static ValidatorHandlerRegistry buildRegistry(Properties props, List<ValidationTableRow> tableRows) {
        String handlersValue = props.getProperty(AppConfig.PROP_HANDLERS);
        if (handlersValue == null) {
            log.error("{} 설정이 없습니다.", AppConfig.PROP_HANDLERS);
            System.exit(ValidationStatus.ERROR.getExitCode());
        }
        String checkersValue = props.getProperty(AppConfig.PROP_CHECKERS);
        if (checkersValue == null) {
            log.error("{} 설정이 없습니다.", AppConfig.PROP_CHECKERS);
            System.exit(ValidationStatus.ERROR.getExitCode());
        }

        Set<String> checkers  = parseCheckers(checkersValue);
        int         bufferSize = parseIntProperty(props, AppConfig.PROP_BUFFER_SIZE, AppConfig.DEFAULT_BUFFER_SIZE);
        int         threads    = parseIntProperty(props, AppConfig.PROP_THREADS,     AppConfig.DEFAULT_THREADS);

        ValidatorHandlerRegistry registry = new ValidatorHandlerRegistry(threads);
        for (String handler : handlersValue.split(",")) {
            switch (handler.trim().toLowerCase()) {
                case AppConfig.HANDLER_ZIP:
                    registry.register(new ZipValidatorHandler(checkers, bufferSize, tableRows));
                    log.info("핸들러 등록: ZipValidatorHandler (checkers: {}, bufferSize: {}, threads: {})", checkers, bufferSize, threads);
                    break;
                default:
                    log.error("알 수 없는 핸들러 설정값: {}", handler.trim());
                    System.exit(ValidationStatus.ERROR.getExitCode());
            }
        }
        return registry;
    }

    /**
     * 시스템 프로퍼티 {@code config.file}에서 설정 파일 경로를 읽어 Properties를 로드한다.
     * 경로 미설정 또는 파일 읽기 실패 시 오류 종료한다.
     *
     * @return 로드된 설정 파일 Properties 객체
     */
    private static Properties loadConfig() {
        String configPath = System.getProperty(AppConfig.CONFIG_FILE_PROPERTY);
        if (configPath == null) {
            log.error("{} 시스템 프로퍼티가 설정되지 않았습니다.", AppConfig.CONFIG_FILE_PROPERTY);
            System.exit(ValidationStatus.ERROR.getExitCode());
        }
        Properties props = new Properties();
        try (InputStreamReader reader = new InputStreamReader(new FileInputStream(configPath), StandardCharsets.UTF_8)) {
            props.load(reader);
        } catch (IOException e) {
            log.error("설정 파일 읽기 실패 [{}]: {}", configPath, e.getMessage());
            System.exit(ValidationStatus.ERROR.getExitCode());
        }
        return props;
    }

    /**
     * Properties에서 정수형 설정값을 읽는다.
     * 값이 없거나 비어있으면 defaultValue를 반환하고, 숫자가 아닌 값이면 오류 종료한다.
     *
     * @param props        설정 파일
     * @param key          프로퍼티 키
     * @param defaultValue 값 미설정 시 사용할 기본값
     * @return 파싱된 정수값 또는 defaultValue
     */
    private static int parseIntProperty(Properties props, String key, int defaultValue) {
        String value = props.getProperty(key);
        if (value == null || value.trim().isEmpty()) return defaultValue;
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            log.error("{} 설정값이 올바르지 않습니다: {}", key, value);
            System.exit(ValidationStatus.ERROR.getExitCode());
            return defaultValue; // unreachable
        }
    }

    /**
     * config.properties의 checkers 문자열을 파싱하여 체커 이름 집합을 반환한다.
     * 알 수 없는 값이 포함되면 오류 종료한다.
     *
     * @param value checkers 설정 문자열 (예: "enc,split,check")
     * @return 유효한 체커 이름의 집합
     */
    private static Set<String> parseCheckers(String value) {
        Set<String> checkers = new HashSet<>();
        for (String c : value.split(",")) {
            String checker = c.trim().toLowerCase();
            switch (checker) {
                case AppConfig.CHECKER_ENC:
                case AppConfig.CHECKER_SPLIT:
                case AppConfig.CHECKER_CHECK:
                    checkers.add(checker);
                    break;
                default:
                    log.error("알 수 없는 체커 설정값: {}", checker);
                    System.exit(ValidationStatus.ERROR.getExitCode());
            }
        }
        return checkers;
    }

    // ===== 유틸리티 =====

    /**
     * 두 ValidationStatus 중 더 심각한 쪽을 반환한다.
     * 심각도: CORRUPTED(2) &gt; ERROR(1) &gt; VALID/UNCHECKED(0)
     *
     * @param a 첫 번째 상태
     * @param b 두 번째 상태
     * @return 심각도가 높은 상태
     */
    private static ValidationStatus worse(ValidationStatus a, ValidationStatus b) {
        return severityOf(a) >= severityOf(b) ? a : b;
    }

    /**
     * ValidationStatus를 비교 가능한 심각도 정수로 변환한다.
     * CORRUPTED=2, ERROR=1, 나머지=0
     *
     * @param s 변환할 상태
     * @return 심각도 정수
     */
    private static int severityOf(ValidationStatus s) {
        switch (s) {
            case CORRUPTED: return 3;
            case ERROR:     return 2;
            case PASS:      return 1;
            default:        return 0;
        }
    }
}
