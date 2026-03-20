package com.mesim.filevalidator.checker;

import com.mesim.filevalidator.model.ValidationResult;
import com.mesim.filevalidator.model.ZipValidationResult;
import com.mesim.filevalidator.parser.ZipParserUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.function.IntFunction;

/**
 * ZIP 파일 CRC-32 무결성 검증 체커.
 *
 * <p>압축 데이터를 직접 읽어 CRC-32를 계산한 뒤, 로컬 파일 헤더에 기록된 값과 비교한다.
 * 값이 다르면 파일이 손상된 것으로 판정한다.</p>
 *
 * <p><b>지원 형식:</b></p>
 * <ul>
 *   <li>단일 ZIP (Stored / Deflate)</li>
 *   <li>WinZip 분할 (.z01 + .zip)</li>
 *   <li>7-Zip 분할 (.zip.001 ~ .zip.00N)</li>
 *   <li>암호화 ZIP — 비밀번호 제공 시 Zip4j로 복호화 후 계산, 미제공 시 PASS 처리</li>
 * </ul>
 *
 * <p>compressedSize = 0(디렉토리 엔트리 등)이면 검증 대상이 없으므로 corrupted=false로 스킵한다.</p>
 */
public class ZipCrcChecker implements Checker {

    private static final Logger logger = LogManager.getLogger(ZipCrcChecker.class);

    private final String password;
    private final int bufferSize;

    public ZipCrcChecker(String password, int bufferSize) {
        this.password = password;
        this.bufferSize = bufferSize;
    }

    @Override
    public ValidationResult check(ValidationResult result) throws IOException {
        ZipValidationResult zipResult = (ZipValidationResult) result;
        String fileName = zipResult.getFileName();

        // 암호화 파일이고 비밀번호 미제공 → CRC 검증 불가, crcSkipped=true 후 반환
        if (zipResult.isActuallyEncrypted() && (password == null || password.isEmpty())) {
            logger.info("[{}] 암호화 파일 — 비밀번호 없음, CRC 검증 스킵 (PASS)", fileName);
            zipResult.setCrcSkipped(true);
            return zipResult;
        }

        // 로컬 헤더 크기 불일치 → 잘못된 compressedSize로 CRC 계산 불가, crcSkipped=true 후 반환
        if (zipResult.isLocalSizeMismatch()) {
            logger.info("[{}] 로컬 헤더 크기 불일치 — 비표준 헤더 값으로 CRC 검증 불가, 스킵 (PASS)", fileName);
            zipResult.setCrcSkipped(true);
            return zipResult;
        }

        // Data Descriptor 파일 또는 디렉토리 엔트리는 compressedSize=0 → CRC 계산 불가
        // calculateCrc() 호출 전에 먼저 체크하여 손상 없음으로 간주
        if (zipResult.getCompressedSize() == 0) {
            logger.info("[{}] compressedSize=0 (Data Descriptor 또는 디렉토리 엔트리), CRC 검증 스킵", fileName);
            zipResult.setCorrupted(false);
            return zipResult;
        }

        // 1단계: 실제 압축 데이터를 읽어 CRC-32를 직접 계산
        // 비밀번호 오류 → WrongPasswordException throw
        // 기타 I/O 실패 → IOException throw
        long calculatedCrc = calculateCrc(zipResult);
        zipResult.setCalculatedCrc32(calculatedCrc);

        // 2단계: 헤더에 기록된 CRC와 계산한 CRC를 비교하여 손상 여부 판정
        long headerCrc = zipResult.getCrc32();

        // 헤더 CRC ≠ 계산 CRC → 데이터가 변조/손상됨
        boolean isCorrupted = (headerCrc != calculatedCrc);
        zipResult.setCorrupted(isCorrupted);

        if (isCorrupted) {
            logger.warn("[{}] 파일 손상 감지! 헤더 CRC={}, 계산 CRC={}", fileName, headerCrc, calculatedCrc);
        } else {
            logger.info("[{}] CRC-32 검증 성공 (파일 정상)", fileName);
        }

        return zipResult;
    }

    /**
     * 파일 유형(단일/WinZip 분할/7z 분할/암호화)에 따라 CRC 계산 방식을 선택하고 실행한다.
     *
     * <p>우선순위: 7z 분할 → WinZip 분할 → 단일(암호화/비암호화)
     * 실패 시 null 반환 없이 IOException(파일 오류) 또는 WrongPasswordException(비밀번호 오류)을 throw한다.</p>
     */
    private long calculateCrc(ZipValidationResult result) throws IOException {
        String fileName = result.getFileName();
        String filePath = result.getFilePath();
        boolean isEncrypted = result.isActuallyEncrypted();

        // 7z 분할 ZIP
        if ("7Z_SPLIT".equals(result.getSplitType())) {
            String dir = new File(filePath).getParent();
            String firstPartPath = dir + File.separator + fileName;
            if (isEncrypted) {
                long crc = ZipParserUtils.calculateEncryptedCRC32(firstPartPath, result.getEntryName(), password, fileName);
                logger.info("[{}] 암호화 7z 분할 ZIP CRC-32 계산 완료: 헤더={}, 계산={}", fileName, result.getCrc32(), crc);
                return crc;
            }
            logger.info("[{}] 7z 분할 ZIP CRC-32 계산 시작", fileName);
            long crc = calculate7zSplitZipCRC32(firstPartPath, result);
            logger.info("[{}] 7z 분할 ZIP CRC-32 계산 완료: 헤더={}, 계산={}", fileName, result.getCrc32(), crc);
            return crc;
        }

        // WinZip 분할 ZIP
        if ("ZIP_SPLIT".equals(result.getSplitType())) {
            if (isEncrypted) {
                long crc = ZipParserUtils.calculateEncryptedCRC32(filePath, result.getEntryName(), password, fileName);
                logger.info("[{}] 암호화 WinZip 분할 ZIP CRC-32 계산 완료: 헤더={}, 계산={}", fileName, result.getCrc32(), crc);
                return crc;
            }
            logger.info("[{}] 분할 ZIP CRC-32 계산 시작", fileName);
            long crc = calculateSplitZipCRC32(filePath, result);
            logger.info("[{}] 분할 ZIP CRC-32 계산 완료: 헤더={}, 계산={}", fileName, result.getCrc32(), crc);
            return crc;
        }

        // 단일 ZIP — 암호화 여부에 따라 분기
        if (isEncrypted) {
            // 비밀번호 오류 시 WrongPasswordException, 다른 실패 시 IOException throw
            long crc = ZipParserUtils.calculateEncryptedCRC32(filePath, result.getEntryName(), password, fileName);
            logger.info("[{}] 암호화 파일 CRC-32 계산 완료: 헤더={}, 계산={}", fileName, result.getCrc32(), crc);
            return crc;
        }

        // 비암호화 단일 ZIP: 로컬 파일 헤더를 건너뛰고 압축 데이터 위치로 이동하여 CRC 계산
        logger.info("[{}] 단일 ZIP CRC-32 계산 시작", fileName);
        try (RandomAccessFile raf = new RandomAccessFile(new File(filePath), "r")) {
            raf.seek(result.getDataOffset());
            long crc = ZipParserUtils.calculateCRC32(raf, result.getCompressedSize(), result.getUncompressedSize(), result.getCompressionMethod(), fileName);
            logger.info("[{}] CRC-32 계산 완료: 헤더={}, 계산={}", fileName, result.getCrc32(), crc);
            return crc;
        }
    }

    /**
     * WinZip 분할 ZIP CRC-32 계산.
     * .z01, .z02, ..., .zip 순서로 읽는다. 첫 파트는 Data Descriptor 시그니처 여부를 확인한다.
     */
    private long calculateSplitZipCRC32(String lastPartPath, ZipValidationResult result) throws IOException {
        String basePath = lastPartPath.substring(0, lastPartPath.lastIndexOf("."));
        return calculateSplitCRC32(result, partNum -> getPartPath(basePath, partNum), true);
    }

    /**
     * 7z 분할 ZIP CRC-32 계산.
     * .zip.001, .zip.002, ..., .zip.00N 순서로 읽는다.
     */
    private long calculate7zSplitZipCRC32(String firstPartPath, ZipValidationResult result) throws IOException {
        String basePath = firstPartPath.substring(0, firstPartPath.lastIndexOf("."));
        return calculateSplitCRC32(result, partNum -> basePath + String.format(".%03d", partNum), false);
    }

    /**
     * 분할 ZIP CRC-32 계산 공통 로직.
     *
     * <p>압축 데이터가 여러 파트에 걸쳐 있으므로, 파트를 순서대로 열어 compressedSize만큼 읽는다.
     * headerSize(= 30 + fileNameLength + extraFieldLength)는 첫 번째 파트에서 로컬 헤더를 건너뛰기 위한 오프셋이다.
     * (ZIP 로컬 헤더 고정 30바이트 + 가변 파일명/Extra Field)</p>
     *
     * @param result               파싱 결과 (compressedSize, compressionMethod 등)
     * @param partPathFn           파트 번호(1-based) → 파트 파일 경로 변환 함수
     * @param checkDataDescriptor  첫 번째 파트 앞에 Data Descriptor 시그니처(4바이트) 존재 여부 확인
     */
    private long calculateSplitCRC32(ZipValidationResult result,
                                     IntFunction<String> partPathFn,
                                     boolean checkDataDescriptor) throws IOException {
        long compressedSize    = result.getCompressedSize();
        int  compressionMethod = result.getCompressionMethod();
        long headerSize        = 30 + result.getFileNameLength() + result.getExtraFieldLength();

        java.util.zip.CRC32 crc = new java.util.zip.CRC32();

        if (compressionMethod == 0) {
            // 무압축(Stored): 파트를 순서대로 열어 compressedSize만큼 읽어 CRC 계산
            byte[] buffer = new byte[bufferSize];
            long totalRead = 0;
            int partNum = 1;
            while (totalRead < compressedSize) {
                String partPath = partPathFn.apply(partNum);
                logger.debug("[{}] 분할 파트 {} 열기: {}", result.getFileName(), partNum, partPath);
                try (RandomAccessFile raf = new RandomAccessFile(new File(partPath), "r")) {
                    if (partNum == 1) {
                        if (checkDataDescriptor) seekToCompressedData(raf, headerSize);
                        else raf.seek(headerSize);
                    }
                    long remaining = compressedSize - totalRead;
                    int read;
                    while ((read = raf.read(buffer, 0, (int) Math.min(buffer.length, remaining))) != -1) {
                        crc.update(buffer, 0, read);
                        totalRead += read;
                        remaining -= read;
                        if (remaining <= 0) break;
                    }
                }
                if (++partNum > 1000) throw new IOException("분할 파트 개수가 너무 많음 (1000개 초과)");
            }
        } else if (compressionMethod == 8) {
            // Deflate: 파트 파일이 끝나면 다음 파트를 열어 Inflater에 연속으로 공급
            java.util.zip.Inflater inflater = new java.util.zip.Inflater(true);
            byte[] inputBuffer  = new byte[bufferSize];
            byte[] outputBuffer = new byte[bufferSize];
            long totalCompressedRead = 0;
            int partNum = 1;
            RandomAccessFile currentRaf = null;
            long currentPartRemaining = 0;
            try {
                while (totalCompressedRead < compressedSize || !inflater.finished()) {
                    if (inflater.needsInput() && totalCompressedRead < compressedSize) {
                        if (currentRaf == null || currentPartRemaining <= 0) {
                            if (currentRaf != null) currentRaf.close();
                            String partPath = partPathFn.apply(partNum);
                            logger.debug("[{}] 분할 파트 {} 열기: {}", result.getFileName(), partNum, partPath);
                            currentRaf = new RandomAccessFile(new File(partPath), "r");
                            if (partNum == 1) {
                                if (checkDataDescriptor) seekToCompressedData(currentRaf, headerSize);
                                else currentRaf.seek(headerSize);
                            }
                            currentPartRemaining = currentRaf.length() - currentRaf.getFilePointer();
                            if (++partNum > 1000) throw new IOException("분할 파트 개수가 너무 많음 (1000개 초과)");
                        }
                        long globalRemaining = compressedSize - totalCompressedRead;
                        long toRead = Math.min(Math.min(inputBuffer.length, currentPartRemaining), globalRemaining);
                        int read = currentRaf.read(inputBuffer, 0, (int) toRead);
                        if (read == -1) { currentPartRemaining = 0; continue; }
                        inflater.setInput(inputBuffer, 0, read);
                        totalCompressedRead += read;
                        currentPartRemaining -= read;
                    }
                    int decompressed = inflater.inflate(outputBuffer);
                    if (decompressed > 0) crc.update(outputBuffer, 0, decompressed);
                    if (inflater.finished() || (totalCompressedRead >= compressedSize && !inflater.needsInput())) break;
                }
            } catch (java.util.zip.DataFormatException e) {
                throw new IOException("압축 해제 실패: " + e.getMessage(), e);
            } finally {
                if (currentRaf != null) try { currentRaf.close(); } catch (IOException ignore) {}
                inflater.end();
            }
        } else {
            throw new IOException("지원하지 않는 압축 방식: " + compressionMethod);
        }

        return crc.getValue();
    }

    /**
     * WinZip 분할 파트 경로 생성.
     * .z01, .z02, ..., .z99+ 순서로 반환하고, 해당 파일이 없으면 마지막 파트(.zip)로 fallback한다.
     */
    private String getPartPath(String basePath, int partNum) {
        String partPath = basePath + String.format(".z%02d", partNum);
        if (new File(partPath).exists()) return partPath;
        logger.debug("파트 파일 없음 ({}), 마지막 파트(.zip)로 대체", partPath);
        return basePath + ".zip";
    }

    /**
     * WinZip 분할 첫 번째 파트에서 압축 데이터 시작 위치로 seek한다.
     *
     * <p>일부 도구(주로 Windows)는 분할 ZIP 첫 파트 앞에 Data Descriptor 시그니처(PK 0x07 0x08) 4바이트를 추가한다.
     * 시그니처가 있으면 headerSize + 4, 없으면 headerSize 위치로 이동한다.</p>
     */
    private void seekToCompressedData(RandomAccessFile raf, long headerSize) throws IOException {
        byte[] sig = new byte[4];
        raf.read(sig);
        if (ZipCheckerUtils.matchesDataDescriptorSig(sig)) {
            raf.seek(headerSize + 4); // 시그니처 4바이트 추가 스킵
        } else {
            raf.seek(headerSize);
        }
    }
}
