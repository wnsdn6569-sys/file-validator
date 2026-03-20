package com.mesim.filevalidator.validator;

import com.mesim.filevalidator.api.PasswordProvider;
import com.mesim.filevalidator.logging.ThreadBufferingAppender;

import com.mesim.filevalidator.config.AppConfig;
import com.mesim.filevalidator.exception.WrongPasswordException;
import com.mesim.filevalidator.checker.ZipCheckerUtils;
import com.mesim.filevalidator.checker.ZipCrcChecker;
import com.mesim.filevalidator.checker.ZipEncryptionChecker;
import com.mesim.filevalidator.checker.ZipSplitChecker;
import com.mesim.filevalidator.model.ValidationResult;
import com.mesim.filevalidator.model.ValidationTableRow;
import com.mesim.filevalidator.model.ZipValidationResult;
import com.mesim.filevalidator.parser.ZipParser;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.mesim.filevalidator.parser.ZipParserUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * ZIP 형식 검증 핸들러.
 *
 * <p>ZipParser로 헤더를 파싱하고, 활성화된 체커(enc → split → check 순)를 순서대로 실행한다.
 * 결과는 JSON 형식으로 stdout(→ validate.log)에 출력하고, 최종 결과 테이블용 ValidationTableRow를 tableRows에 수집한다.</p>
 *
 * <p><b>처리 대상:</b></p>
 * <ul>
 *   <li>단일 ZIP (.zip)</li>
 *   <li>WinZip 분할 (.z01 ~ .zNN + .zip) — .zip 진입점으로 처리</li>
 *   <li>7-Zip 분할 (.zip.001 ~ .zip.00N) — .zip.001 진입점으로 처리</li>
 * </ul>
 *
 * <p><b>체커 의존성:</b> check(CRC) 활성화 시 enc/split이 없으면 암호화/분할 파일에서 오류 처리.</p>
 */
public class ZipValidatorHandler implements ValidatorHandler {

    private static final Logger log = LogManager.getLogger(ZipValidatorHandler.class);

    private final Set<String> checkers;
    private final int bufferSize;
    private final List<ValidationTableRow> tableRows;

    public ZipValidatorHandler(Set<String> checkers, int bufferSize, List<ValidationTableRow> tableRows) {
        this.checkers   = checkers;
        this.bufferSize = bufferSize;
        this.tableRows  = tableRows;
    }

    /**
     * .zip, .z01~.zNN, .zip.001~.zip.00N 확장자를 지원한다.
     * @param file 검증 대상 파일
     * @return ZIP 형식 여부
     */
    @Override
    public boolean supports(File file) {
        String name = file.getName().toLowerCase();
        return name.endsWith(".zip")
                || name.matches(".*\\.z\\d+$")
                || name.matches(".*\\.zip\\.\\d+$");
    }

    /**
     * 파일 그룹이 암호화되어 있는지 빠르게 판별한다.
     *
     * <p>ZipParser 없이 파일 앞부분만 읽어 암호화 여부를 판단한다 (라이브러리 모드용).</p>
     * <ul>
     *   <li>Case 1: 로컬 파일 헤더(PK 0x03 0x04)로 시작 → 단일 ZIP 또는 7z 분할 첫 번째 파트
     *       → flag(offset 6-7) 비트 0 또는 method(offset 8-9) = 99로 판별</li>
     *   <li>Case 2: 로컬 헤더 없음 → WinZip 분할 마지막 파트(.zip)
     *       → EOCD에서 CD 오프셋을 찾아 첫 번째 CD 엔트리의 암호화 플래그 확인</li>
     * </ul>
     *
     * @param group collectGroups()가 반환한 파일 그룹
     * @return 암호화 파일이면 true, 판별 불가이면 false
     */
    @Override
    public boolean needsPassword(List<File> group) {
        File file = group.get(0);
        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
            byte[] sig = new byte[4];
            if (raf.read(sig) < 4) return false;

            // Case 1: 로컬 파일 헤더로 시작 → 단일 ZIP 또는 7z 분할 첫 번째 파트
            if (sig[0] == 0x50 && sig[1] == 0x4B && sig[2] == 0x03 && sig[3] == 0x04) {
                byte[] rest = new byte[6];
                if (raf.read(rest) < 6) return false;
                int flag   = (rest[2] & 0xFF) | ((rest[3] & 0xFF) << 8);
                int method = (rest[4] & 0xFF) | ((rest[5] & 0xFF) << 8);
                return ZipCheckerUtils.isEncryptedByRawFlags(flag, method);
            }

            // Case 2: 로컬 파일 헤더가 없음 → WinZip 분할의 마지막 파트일 수 있음
            // .z01 검색 없이 이 파일 내 Central Directory에서 직접 암호화 플래그 확인
            long eocdPos = ZipParserUtils.findEOCD(raf);
            if (eocdPos == -1) return false;

            raf.seek(eocdPos + 4);
            raf.skipBytes(2); // disk number
            raf.skipBytes(2); // CD start disk
            raf.skipBytes(2); // entries on disk
            raf.skipBytes(2); // total entries
            raf.skipBytes(4); // CD size
            long cdOffset = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()));

            // cdOffset이 파일 범위를 벗어나면 판별 불가 (ZIP64 또는 비정상 구조)
            if (cdOffset >= raf.length()) return false;

            // Central Directory 첫 번째 엔트리 (50 4B 01 02) 에서 암호화 플래그 확인
            raf.seek(cdOffset);
            byte[] cdSig = new byte[4];
            if (raf.read(cdSig) < 4) return false;
            if (cdSig[0] != 0x50 || cdSig[1] != 0x4B || cdSig[2] != 0x01 || cdSig[3] != 0x02) return false;

            raf.skipBytes(4); // version made by + version needed
            byte[] flagMethod = new byte[4];
            if (raf.read(flagMethod) < 4) return false;
            int flag   = (flagMethod[0] & 0xFF) | ((flagMethod[1] & 0xFF) << 8);
            int method = (flagMethod[2] & 0xFF) | ((flagMethod[3] & 0xFF) << 8);
            return ZipCheckerUtils.isEncryptedByRawFlags(flag, method);

        } catch (IOException e) {
            return false;
        }
    }

    /**
     * 파일 목록에서 ZIP 형식의 파일/그룹을 수집한다.
     * - 7z 분할(.zip.001~): baseName 기준으로 묶어 [firstPart, lastPart] 그룹으로 반환
     *   예) archive.zip.001, archive.zip.002, archive.zip.003
     *     → 키: "archive.zip", 값: [archive.zip.001, archive.zip.002, archive.zip.003]
     *     → 그룹: [archive.zip.001, archive.zip.003]
     * - 단일 ZIP(.zip): 단일 그룹으로 반환
     *   (WinZip 분할 .z01~.zNN은 .zip 파서가 내부적으로 처리하므로 여기서 별도 그룹핑 불필요)
     * @param allFiles 디렉토리에서 수집한 전체 파일 목록
     * @return 처리할 파일 그룹 목록
     */
    @Override
    public List<List<File>> collectGroups(List<File> allFiles) {
        List<List<File>> groups = new ArrayList<>();

        // 7z 분할 파일 그룹핑
        // 분할 파일은 README에 명시된 대로 올바른 확장자가 필수이므로 확장자 패턴으로만 판별
        Map<String, List<File>> sevenZipGroups = new HashMap<>();
        for (File f : allFiles) {
            if (f.getName().matches(".*\\.zip\\.\\d+$")) {
                String baseName = f.getName().replaceAll("\\.\\d+$", "");
                sevenZipGroups.computeIfAbsent(baseName, k -> new ArrayList<>()).add(f);
            }
        }

        // 7z 분할 그룹 추가: [firstPart, lastPart] 순서
        for (List<File> parts : sevenZipGroups.values()) {
            parts.sort(Comparator.comparing(File::getName)); // 001, 002, ... 순서 보장
            groups.add(Arrays.asList(parts.get(0), parts.get(parts.size() - 1)));
        }

        // 단일 ZIP 추가: .zip으로 끝나는 파일 중 7z 분할 baseName이 아닌 것
        // (WinZip 분할은 파서가 내부적으로 .z01~.zNN을 찾아 처리)
        for (File f : allFiles) {
            if (!f.getName().toLowerCase().endsWith(".zip")) continue;
            if (sevenZipGroups.containsKey(f.getName())) continue; // 7z baseName은 이미 처리됨
            groups.add(Collections.singletonList(f));
        }

        return groups;
    }

    /**
     * 단일 ZIP 또는 WinZip 분할 ZIP을 검증하고 결과를 stdout에 출력한다.
     * .zip.001 직접 지정 시 같은 디렉토리에서 마지막 파트를 찾아 7z 분할 처리로 라우팅한다.
     * @param file             검증할 파일 (.zip, .z01 등, 또는 .zip.001)
     * @param passwordProvider 파일별 비밀번호 공급자 (없으면 null)
     * @return 검증 결과 상태
     */
    @Override
    public ValidationStatus validate(File file, PasswordProvider passwordProvider) {
        // .zip.001 직접 지정: 같은 디렉토리에서 마지막 파트를 찾아 split 처리로 라우팅
        if (file.getName().matches(".*\\.zip\\.001$")) {
            File lastPart = findLastSevenZipPart(file);
            if (lastPart == null) {
                ValidationStatus status = ValidationStatus.ERROR;
                ThreadBufferingAppender.startBuffering();
                try {
                    ThreadBufferingAppender.print("\n");
                    log.info("========== [{}] 검증 시작 ==========", file.getName());
                    log.error("[{}] 7z 분할 마지막 파트를 찾을 수 없음 (디렉토리에 .zip.002 이상 없음)", file.getName());
                    log.info("========== [{}] 검증 완료 ==========", file.getName());
                    tableRows.add(ValidationTableRow.error(file.getName()));
                    return status;
                } finally {
                    archiveIfNeeded(status, file.getName());
                    ThreadBufferingAppender.flush();
                }
            }
            return validateSplit(lastPart, file, passwordProvider);
        }

        ValidationStatus status = ValidationStatus.ERROR;
        ThreadBufferingAppender.startBuffering();
        try {
            // .zip.002 이상 단독 지정은 지원하지 않음
            if (file.getName().matches(".*\\.zip\\.\\d+$")) {
                ThreadBufferingAppender.print("\n");
                log.info("========== [{}] 검증 시작 ==========", file.getName());
                log.error("[{}] 7z 분할 파일은 첫 번째 파트(.zip.001)를 지정하세요.", file.getName());
                log.info("========== [{}] 검증 완료 ==========", file.getName());
                tableRows.add(ValidationTableRow.error(file.getName()));
                return status;
            }
            ThreadBufferingAppender.print("\n");
            log.info("========== [{}] 검증 시작 ==========", file.getName());
            ZipValidationResult result = runCheckers(new ZipParser().parse(file.getPath()), passwordProvider);
            log.info("========== [{}] 검증 완료 ==========", file.getName());
            printResult(result);
            tableRows.add(ValidationTableRow.fromResult(result));
            status = toStatus(result);
            return status;
        } catch (Exception e) {
            log.error("[{}] 검증 중 예외 발생: {}", file.getName(), e.getMessage());
            tableRows.add(ValidationTableRow.error(file.getName()));
            return status;
        } finally {
            archiveIfNeeded(status, file.getName());
            ThreadBufferingAppender.flush();
        }
    }

    /**
     * ERROR 또는 CORRUPTED 파일의 버퍼 로그를 archive 디렉토리에 저장한다.
     * -Darchive.dir 시스템 프로퍼티가 없으면 아무것도 하지 않는다.
     */
    private void archiveIfNeeded(ValidationStatus status, String fileName) {
        if (status != ValidationStatus.ERROR && status != ValidationStatus.CORRUPTED) return;
        String archiveDirPath = System.getProperty(AppConfig.ARCHIVE_DIR_PROPERTY);
        if (archiveDirPath == null || archiveDirPath.trim().isEmpty()) return;
        ThreadBufferingAppender.writeBufferToFile(new File(archiveDirPath, fileName + ".log"));
    }

    /**
     * .zip.001 파일과 같은 디렉토리에서 7z 분할 마지막 파트를 찾는다.
     * .zip.002 이상 파일 중 이름 순으로 가장 마지막 파트를 반환한다.
     * @param firstPart .zip.001 파일
     * @return 마지막 파트 파일, 없으면 null
     */
    private File findLastSevenZipPart(File firstPart) {
        String baseName = firstPart.getName().replaceAll("\\.\\d+$", ""); // "archive.zip"
        File dir = firstPart.getParentFile();
        File[] parts = dir.listFiles(f -> f.getName().matches(
                baseName.replace(".", "\\.") + "\\.\\d+$"));
        if (parts == null || parts.length <= 1) return null; // 파트가 1개뿐이면 분할 아님
        Arrays.sort(parts, Comparator.comparing(File::getName).reversed());
        return parts[0]; // 이름 역순 정렬 후 첫 번째 = 마지막 파트
    }

    /**
     * 7z 분할 ZIP을 검증하고 결과를 stdout에 출력한다.
     * EOCD가 있는 마지막 파트와 로컬 파일 헤더가 있는 첫 번째 파트를 분리하여 파싱한다.
     * @param lastPart         EOCD가 있는 마지막 파트 (.zip.00N)
     * @param firstPart        로컬 파일 헤더가 있는 첫 번째 파트 (.zip.001)
     * @param passwordProvider 파일별 비밀번호 공급자 (없으면 null)
     * @return 검증 결과 상태
     */
    @Override
    public ValidationStatus validateSplit(File lastPart, File firstPart, PasswordProvider passwordProvider) {
        ValidationStatus status = ValidationStatus.ERROR;
        ThreadBufferingAppender.startBuffering();
        try {
            ThreadBufferingAppender.print("\n");
            log.info("========== [{}] 검증 시작 ==========", firstPart.getName());
            ZipValidationResult result = runCheckers(
                    new ZipParser().parse(lastPart.getPath(), firstPart.getPath()), passwordProvider
            );
            log.info("========== [{}] 검증 완료 ==========", firstPart.getName());
            printResult(result);
            tableRows.add(ValidationTableRow.fromResult(result));
            status = toStatus(result);
            return status;
        } catch (Exception e) {
            log.error("[{}] 검증 중 예외 발생: {}", firstPart.getName(), e.getMessage());
            tableRows.add(ValidationTableRow.error(firstPart.getName()));
            return status;
        } finally {
            archiveIfNeeded(status, firstPart.getName());
            ThreadBufferingAppender.flush();
        }
    }

    /**
     * 파싱 결과에 체커 체인(enc → split → check)을 순서대로 실행한다.
     *
     * <p>config.properties의 checkers 설정에 포함된 체커만 실행한다.
     * check(CRC) 실행 시, enc 없는데 암호화 파일이거나 split 없는데 분할 파일이면 IOException을 던진다.</p>
     *
     * @param result           파서가 반환한 raw 파싱 결과
     * @param passwordProvider 파일별 비밀번호 공급자 (CLI 모드에서는 null)
     * @return 체커 체인 실행 후 최종 검증 결과
     * @throws IOException 체커 의존성 위반 또는 CRC 계산 실패 시
     */
    private ZipValidationResult runCheckers(ZipValidationResult result, PasswordProvider passwordProvider) throws IOException {
        ValidationResult r = result;
        if (checkers.contains(AppConfig.CHECKER_ENC))   r = new ZipEncryptionChecker().check(r);
        if (checkers.contains(AppConfig.CHECKER_SPLIT)) r = new ZipSplitChecker().check(r);
        if (checkers.contains(AppConfig.CHECKER_CHECK)) {
            if (!checkers.contains(AppConfig.CHECKER_ENC) && result.isActuallyEncrypted()) {
                throw new IOException("암호화 파일이지만 enc 체커가 비활성화되어 CRC 검사 불가: " + result.getFileName());
            }
            if (!checkers.contains(AppConfig.CHECKER_SPLIT) && result.isActuallySplit()) {
                throw new IOException("분할 파일이지만 split 체커가 비활성화되어 CRC 검사 불가: " + result.getFileName());
            }
            // 암호화 파일은 비밀번호 없이 호출 → ZipCrcChecker가 crcSkipped=true 설정 후 반환 (PASS)
            // 비암호화 파일은 정상 CRC 계산
            r = new ZipCrcChecker(null, bufferSize).check(r);
        }
        return (ZipValidationResult) r;
    }

    @Override
    public boolean hasChecker(String checker) {
        return checkers.contains(checker);
    }

    private ValidationStatus toStatus(ZipValidationResult result) {
        if (Boolean.TRUE.equals(result.isCorrupted())) return ValidationStatus.CORRUPTED;
        if (result.isCrcSkipped()) return ValidationStatus.PASS;
        return ValidationStatus.VALID;
    }


    /**
     * 검증 결과를 JSON 형식으로 stdout에 출력한다.
     * 전체 JSON을 StringBuilder로 조립한 뒤 한 번에 출력하여 멀티스레드 환경에서 로그가 뒤섞이지 않도록 한다.
     * @param result 출력할 검증 결과 객체
     */
    private void printResult(ZipValidationResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");

        // 로컬 파일 헤더
        sb.append("  \"signature\": \"").append(String.format("0x%08X", result.getSignature())).append("\",\n");
        sb.append("  \"version\": ").append(result.getVersion()).append(",\n");
        sb.append("  \"generalPurposeBitFlag\": ").append(result.getGeneralPurposeBitFlag()).append(",\n");
        sb.append("  \"compressionMethod\": ").append(result.getCompressionMethod()).append(",\n");
        sb.append("  \"lastModifiedTime\": ").append(result.getLastModifiedTime()).append(",\n");
        sb.append("  \"headerCrc32\": \"").append(toHex(result.getCrc32())).append("\",\n");
        sb.append("  \"compressedSize\": ").append(result.getCompressedSize()).append(",\n");
        sb.append("  \"uncompressedSize\": ").append(result.getUncompressedSize()).append(",\n");
        sb.append("  \"fileNameLength\": ").append(result.getFileNameLength()).append(",\n");
        sb.append("  \"extraFieldLength\": ").append(result.getExtraFieldLength()).append(",\n");
        sb.append("  \"entryName\": ").append(toJsonString(result.getEntryName())).append(",\n");
        sb.append("  \"extraField\": ").append(result.getExtraField() != null ? "\"" + toHex(result.getExtraField()) + "\"" : "null").append(",\n");
        sb.append("\n");

        // 검증 결과
        sb.append("  \"calculatedCrc32\": ").append(result.getCalculatedCrc32() != null ? "\"" + toHex(result.getCalculatedCrc32()) + "\"" : "null").append(",\n");
        sb.append("  \"zip64\": ").append(Boolean.TRUE.equals(result.isZip64())).append(",\n");
        sb.append("  \"hasDataDescriptor\": ").append(Boolean.TRUE.equals(result.hasDataDescriptor())).append(",\n");
        sb.append("  \"encrypted\": ").append(result.isEncrypted()).append(",\n");
        sb.append("  \"encryptionType\": ").append(toJsonString(result.getEncryptionType())).append(",\n");
        sb.append("  \"split\": ").append(result.isSplit()).append(",\n");
        sb.append("  \"splitType\": ").append(toJsonString(result.getSplitType())).append(",\n");
        sb.append("  \"localSizeMismatch\": ").append(result.isLocalSizeMismatch()).append(",\n");
        sb.append("  \"crcSkipped\": ").append(result.isCrcSkipped()).append(",\n");
        sb.append("  \"corrupted\": ").append(result.isCorrupted()).append("\n");

        sb.append("}\n");
        ThreadBufferingAppender.print(sb.toString());
    }

    /**
     * 문자열을 JSON 문자열 값으로 변환한다.
     * null이면 JSON null, 값이 있으면 따옴표로 감싼 이스케이프된 문자열을 반환한다.
     * @param value 변환할 문자열
     * @return JSON 문자열 표현 ("value" 또는 null)
     */
    private String toJsonString(String value) {
        if (value == null) return "null";
        return "\"" + escape(value) + "\"";
    }

    /**
     * JSON 출력용 문자열 이스케이프 처리.
     * 백슬래시와 큰따옴표를 이스케이프한다.
     * @param str 이스케이프할 문자열 (null이면 빈 문자열 반환)
     * @return 이스케이프된 문자열
     */
    private String escape(String str) {
        if (str == null) return "";
        return str.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /**
     * 압축 방식 코드를 사람이 읽을 수 있는 이름으로 변환한다.
     * @param method ZIP 압축 방식 코드 (0: Stored, 8: Deflate, 99: WinZip AES)
     * @return 압축 방식 이름 문자열
     */
    private String getCompressionMethodName(int method) {
        switch (method) {
            case 0: return "Stored";
            case 8: return "Deflate";
            case 99: return "WinZip AES";
            default: return "Unknown (" + method + ")";
        }
    }

    /**
     * CRC-32 값을 16진수 문자열로 변환한다.
     * @param value CRC-32 값 (null이면 "null" 반환)
     * @return "0x" 접두사가 붙은 8자리 대문자 16진수 문자열
     */
    private String toHex(Long value) {
        if (value == null) return "null";
        return String.format("0x%08X", value);
    }

    private String toHex(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }
}
