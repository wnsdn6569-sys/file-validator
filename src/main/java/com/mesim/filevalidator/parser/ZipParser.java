package com.mesim.filevalidator.parser;

import com.mesim.filevalidator.checker.ZipCheckerUtils;
import com.mesim.filevalidator.model.ZipValidationResult;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;

/**
 * ZIP 파일 파싱 구현체.
 *
 * <p>ZIP 파일 구조를 분석하여 검증에 필요한 메타데이터를 추출한다.
 * CRC 계산, 암호화/분할 판별은 각 체커(ZipCrcChecker 등)가 별도로 담당하며,
 * 이 클래스는 "헤더에서 데이터를 읽는 것"에만 집중한다.</p>
 *
 * <p><b>파싱 흐름 (단일 ZIP):</b></p>
 * <ol>
 *   <li>파일 끝에서 EOCD(End of Central Directory) 탐색 → CD 오프셋 확보</li>
 *   <li>ZIP64 여부 확인 (EOCD 앞에 ZIP64 EOCD Locator가 있으면 ZIP64)</li>
 *   <li>파일 앞에서 로컬 파일 헤더 파싱 (첫 번째 파일 엔트리 기준)</li>
 *   <li>Data Descriptor / CRC=0 감지 시 Central Directory에서 실제 크기·CRC 보완</li>
 * </ol>
 *
 * <p><b>분할 ZIP 처리:</b></p>
 * <ul>
 *   <li>WinZip 분할(.z01~.zNN + .zip): .zip에서 EOCD, .z01에서 로컬 헤더 파싱</li>
 *   <li>7-Zip 분할(.zip.001~.zip.00N): {@link #parse(String, String)} 오버로드 사용</li>
 * </ul>
 */
public class ZipParser implements Parser<ZipValidationResult> {

    private static final Logger logger = LogManager.getLogger(ZipParser.class);

    // EOCD 최소 크기 (바이트) - 이보다 작은 파일은 유효한 ZIP이 아님
    private static final int EOCD_MIN_SIZE = 22;


    /**
     * 단일 ZIP 또는 WinZip 분할 ZIP(.z01)을 파싱하여 검증 결과 객체를 반환한다.
     *
     * <p>WinZip 분할 판별: EOCD의 diskNumber &gt; 0 이거나 같은 경로에 .z01 파일이 존재하면 분할로 간주.
     * 분할이면 .z01에서 로컬 파일 헤더를 읽고, .zip에서는 EOCD만 읽는다.</p>
     *
     * @param filePath 검증할 ZIP 파일 경로 (.zip)
     * @return 파싱된 raw 데이터가 담긴 ZipValidationResult
     * @throws IOException 파일이 너무 작거나, EOCD를 찾을 수 없거나, 시그니처가 유효하지 않은 경우
     */
    @Override
    public ZipValidationResult parse(String filePath) throws IOException {
        File file = new File(filePath);
        String fileName = file.getName();
        String extension = fileName.contains(".") ? fileName.substring(fileName.lastIndexOf(".")) : "";

        ZipValidationResult result = new ZipValidationResult();
        result.setFilePath(filePath);
        result.setFileName(fileName);
        result.setExtension(extension);

        logger.info("[{}] ZIP 파일 파싱 시작 (크기: {} bytes)", fileName, file.length());

        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
            // RandomAccessFile: EOCD 역방향 탐색 + 로컬 헤더(앞) / CD(뒤) 동시 접근이 필요해 InputStream 대신 사용

            // 파일 크기가 EOCD 최소 크기보다 작으면 유효한 ZIP 파일이 아님
            if (raf.length() < EOCD_MIN_SIZE) {
                logger.error("[{}] 파일 크기({} bytes)가 EOCD 최소 크기({} bytes)보다 작아 유효한 ZIP이 아님",
                        fileName, raf.length(), EOCD_MIN_SIZE);
                throw new IOException("파일 크기가 너무 작아 유효한 ZIP 파일이 아님");
            }

            // 1. EOCD 탐색
            long eocdPos = ZipParserUtils.findEOCD(raf);
            if (eocdPos == -1) {
                logger.error("[{}] EOCD를 찾을 수 없음 — 파일 손상 또는 ZIP이 아님", fileName);
                throw new IOException("EOCD를 찾을 수 없음");
            }

            // 2. ZIP64 EOCD Locator 확인 후 분기
            if (ZipParserUtils.isZip64EOCD(raf, eocdPos)) {
                ZipParserUtils.parseZip64EOCD(raf, eocdPos, fileName, result);
            } else {
                ZipParserUtils.parseEOCD(raf, eocdPos, fileName, result);
            }

            // 3. 로컬 파일 헤더 파싱
            // WinZip 분할: 로컬 헤더가 .z01(첫 번째 파트)에 있으므로 .z01에서 파싱
            // 단일 ZIP:    파일 자체 앞부분에서 파싱
            // 분할 판별:   EOCD diskNumber > 0(분할 ZIP 표시) 또는 .z01 파일 존재 여부로 확인
            String z01Path = filePath.substring(0, filePath.lastIndexOf(".")) + ".z01"; // "archive.zip" → "archive.z01"
            File z01File = new File(z01Path);

            if (result.getDiskNumber() > 0 || z01File.exists()) {
                logger.debug("[{}] 분할 ZIP 감지, .z01 경로 유추: {}", fileName, z01Path);
                if (!z01File.exists()) {
                    logger.error("[{}] .z01 파일을 찾을 수 없음: {}", fileName, z01Path);
                    return result;
                }
                logger.debug("[{}] .z01 파일 존재 확인 완료: {}", fileName, z01Path);
                try (RandomAccessFile z01Raf = new RandomAccessFile(z01File, "r")) {
                    seekToLocalFileHeader(z01Raf, fileName);
                    ZipParserUtils.parseLocalFileHeader(z01Raf, fileName, result);
                }
            } else {
                // 단일 ZIP이면 파일 시작부터 로컬 파일 헤더 파싱
                // 디렉토리 엔트리(이름이 /로 끝남)이면 첫 번째 파일 엔트리를 찾을 때까지 스킵
                logger.debug("[{}] 단일 ZIP, 로컬 파일 헤더 파싱 시작", fileName);
                raf.seek(0);
                ZipParserUtils.parseLocalFileHeader(raf, fileName, result);
                // 디렉토리 엔트리이면 CD에서 첫 번째 파일 엔트리의 로컬 헤더 오프셋을 찾아 이동
                if (result.getEntryName() != null && result.getEntryName().endsWith("/")) {
                    logger.debug("[{}] 첫 번째 엔트리가 디렉토리, CD에서 첫 번째 파일 엔트리 탐색", fileName);
                    long firstFileOffset = ZipParserUtils.findFirstFileLocalHeaderOffset(raf, result.getCentralDirectoryOffset(), fileName);
                    if (firstFileOffset == -2) {
                        logger.error("[{}] Central Directory 손상 또는 부재 — 파일 손상됨", fileName);
                        throw new IOException("Central Directory를 찾을 수 없음");
                    }
                    if (firstFileOffset == -1) {
                        // 디렉토리만 있는 ZIP — 검증할 파일 없음, CRC 스킵 후 VALID 처리
                        logger.info("[{}] ZIP에 파일 엔트리 없음 (디렉토리만 존재) — CRC 검증 스킵", fileName);
                        return result;
                    }
                    raf.seek(firstFileOffset);
                    ZipParserUtils.parseLocalFileHeader(raf, fileName, result);
                }

                // 4. Data Descriptor 여부 확인
                // General Purpose Bit Flag 비트 3 = 1 이면 Data Descriptor 사용
                // → 로컬 헤더에 CRC/크기가 0으로 기록되고, 압축 데이터 뒤에 실제 값이 별도 기록됨
                boolean hasDataDescriptor = (result.getGeneralPurposeBitFlag() & 0x08) != 0;
                result.setHasDataDescriptor(hasDataDescriptor);

                // 5. Data Descriptor 파일이거나 로컬 헤더에 CRC/크기가 0인 경우 Central Directory에서 보완
                // Windows 기본 압축, 일부 Mac 툴 등은 로컬 헤더에 0을 기록하므로 CD에서 실제 값을 읽어야 함
                long compressedSize = result.getCompressedSize();
                long uncompressedSize = result.getUncompressedSize();
                // localSizeMismatch: 기존 CD 보정 조건(hasDataDescriptor/size=0/crc=0)이 아닌데도
                // 로컬 헤더 compressedSize가 파일 구조상 불가능한 값인 경우 (Alzip 등 비표준 툴 버그)
                // 단일 엔트리 ZIP에서만 의미 있는 체크 — 멀티 엔트리는 첫 엔트리 크기가 cdOffset보다 작은 게 정상
                boolean needsCdCorrection = hasDataDescriptor || compressedSize == 0 || uncompressedSize == 0 || result.getCrc32() == 0;
                boolean localSizeMismatch = !needsCdCorrection
                        && result.getEntryCount() == 1
                        && result.getDataOffset() + compressedSize < result.getCentralDirectoryOffset();
                result.setLocalSizeMismatch(localSizeMismatch);
                if (localSizeMismatch) {
                    logger.warn("[{}] 로컬 헤더 크기 불일치 감지: dataOffset={} + compressedSize={} < cdOffset={} — 헤더 값이 비표준 (Alzip 등), CRC 검증 스킵 예정",
                            fileName, result.getDataOffset(), compressedSize, result.getCentralDirectoryOffset());
                }
                if (needsCdCorrection) {
                    logger.debug("[{}] Data Descriptor/CRC=0/로컬 헤더 크기 불일치 감지, Central Directory에서 읽기 시도", fileName);
                    try {
                        long[] sizes = ZipParserUtils.readSizeFromCentralDirectory(
                                raf,
                                result.getCentralDirectoryOffset(),
                                result.getEntryName(),
                                fileName
                        );
                        result.setCompressedSize(sizes[0]);
                        result.setUncompressedSize(sizes[1]);
                        if (result.getCrc32() == 0 && sizes[2] != 0) {
                            result.setCrc32(sizes[2]);
                        }
                        logger.info("[{}] Central Directory에서 크기 읽기 성공: 압축={}, 원본={}, CRC32={}",
                                   fileName, sizes[0], sizes[1], sizes[2]);
                    } catch (IOException e) {
                        logger.warn("[{}] Central Directory에서 크기 읽기 실패: {}", fileName, e.getMessage());
                    }
                }
            }
        }

        return result;
    }

    /**
     * 7-Zip 분할 ZIP을 파싱한다.
     *
     * <p>7-Zip 분할은 파트가 단순히 바이너리로 분할되어 있어,
     * EOCD(Central Directory 포함)는 마지막 파트에, 로컬 파일 헤더는 첫 번째 파트에 위치한다.
     * 따라서 두 파일을 각각 따로 열어서 파싱해야 한다.</p>
     *
     * @param eocdFilePath  EOCD가 있는 마지막 파트 경로 (.zip.00N)
     * @param firstPartPath 로컬 파일 헤더가 있는 첫 번째 파트 경로 (.zip.001)
     * @return 파싱된 raw 데이터가 담긴 ZipValidationResult
     * @throws IOException 파일이 손상됐거나 EOCD/로컬 헤더를 찾을 수 없는 경우
     */
    public ZipValidationResult parse(String eocdFilePath, String firstPartPath) throws IOException {
        File eocdFile = new File(eocdFilePath);
        File firstPart = new File(firstPartPath);
        String fileName = firstPart.getName(); // 대표 파일명은 첫 번째 파트 기준
        String extension = fileName.contains(".") ? fileName.substring(fileName.lastIndexOf(".")) : "";

        ZipValidationResult result = new ZipValidationResult();
        result.setFilePath(eocdFilePath);
        result.setFileName(fileName);
        result.setExtension(extension);

        // 1. 마지막 파트에서 EOCD 탐색
        try (RandomAccessFile eocdRaf = new RandomAccessFile(eocdFile, "r")) {

            if (eocdRaf.length() < EOCD_MIN_SIZE) {
                logger.error("[{}] 마지막 파트 크기({} bytes)가 너무 작아 유효한 ZIP이 아님",
                        fileName, eocdRaf.length());
                throw new IOException("마지막 파트 크기가 너무 작아 유효한 ZIP 파일이 아님");
            }

            long eocdPos = ZipParserUtils.findEOCD(eocdRaf);
            if (eocdPos == -1) {
                logger.error("[{}] EOCD를 찾을 수 없음 — 파일 손상 또는 ZIP이 아님: {}", fileName, eocdFilePath);
                throw new IOException("EOCD를 찾을 수 없음");
            }

            // 2. ZIP64 EOCD Locator 확인 후 분기
            if (ZipParserUtils.isZip64EOCD(eocdRaf, eocdPos)) {
                ZipParserUtils.parseZip64EOCD(eocdRaf, eocdPos, fileName, result);
            } else {
                ZipParserUtils.parseEOCD(eocdRaf, eocdPos, fileName, result);
            }
        }

        // 3. 첫 번째 파트에서 로컬 파일 헤더 파싱
        logger.info("[{}] 7z 분할 ZIP 파싱 시작 (EOCD 파트: {}, 첫 번째 파트: {})", fileName, eocdFilePath, firstPartPath);
        try (RandomAccessFile firstRaf = new RandomAccessFile(firstPart, "r")) {
            seekToLocalFileHeader(firstRaf, fileName);
            ZipParserUtils.parseLocalFileHeader(firstRaf, fileName, result);
        }

        return result;
    }

    /**
     * 분할 ZIP 첫 번째 파트에서 로컬 파일 헤더 시작 위치로 seek한다.
     *
     * <p>일부 도구(주로 Windows)는 분할 시 첫 번째 파트 맨 앞에
     * Data Descriptor 시그니처(PK 0x07 0x08) 4바이트를 추가로 붙인다.
     * 이 경우 오프셋 4에서 로컬 헤더가 시작하므로 seek(4) 상태를 유지하고,
     * 시그니처가 없으면 seek(0)으로 되돌린다.</p>
     *
     * @param raf      읽을 RandomAccessFile
     * @param fileName 로그용 파일명
     * @throws IOException 파일 읽기 오류 발생 시
     */
    private void seekToLocalFileHeader(RandomAccessFile raf, String fileName) throws IOException {
        byte[] sig = new byte[4];
        raf.seek(0);
        raf.read(sig);

        if (ZipCheckerUtils.matchesDataDescriptorSig(sig)) {
            logger.debug("[{}] Data Descriptor 시그니처 감지, 4바이트 스킵", fileName);
        } else {
            raf.seek(0);
        }
    }
}
