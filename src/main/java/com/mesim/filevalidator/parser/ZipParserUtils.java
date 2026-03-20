package com.mesim.filevalidator.parser;

import com.mesim.filevalidator.exception.WrongPasswordException;
import com.mesim.filevalidator.model.ZipValidationResult;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.zip.CRC32;
import java.util.zip.Inflater;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

/**
 * ZIP 파일 파싱 유틸리티.
 *
 * <p>ZIP 스펙(PKWARE APPNOTE)에 따라 EOCD, Central Directory, 로컬 파일 헤더를 파싱하는
 * 정적 메서드 모음이다. ZIP과 ZIP64 두 형식을 모두 지원한다.</p>
 *
 * <p><b>ZIP 파일 구조 (끝에서부터 읽는 순서):</b></p>
 * <pre>
 *   [로컬 파일 헤더 + 압축 데이터] × N  ← 파일 앞부분
 *   [Central Directory] × N              ← 파일 뒷부분
 *   [ZIP64 EOCD]                         ← ZIP64 전용 (선택)
 *   [ZIP64 EOCD Locator]                 ← ZIP64 전용 (선택)
 *   [EOCD]                               ← 항상 존재, 파일 맨 끝
 * </pre>
 *
 * <p>모든 수치는 리틀 엔디안이므로 {@link Integer#reverseBytes} / {@link Long#reverseBytes}로 변환한다.</p>
 */
public class ZipParserUtils {

    private static final Logger logger = LogManager.getLogger(ZipParserUtils.class);

    private static final int LOCAL_FILE_HEADER_SIGNATURE = 0x04034b50;  // ZIP 로컬 헤더 시그니처
    private static final int CENTRAL_DIRECTORY_SIGNATURE = 0x02014b50;  // Central Directory 헤더 시그니처
    private static final int EOCD_SIGNATURE = 0x06054b50;               // EOCD 시그니처
    private static final int ZIP64_EOCD_SIGNATURE = 0x06064b50;         // ZIP64 EOCD 시그니처
    private static final int ZIP64_EOCD_LOCATOR_SIGNATURE = 0x07064b50; // ZIP64 EOCD Locator 시그니처
    private static final int ZIP64_EXTRA_FIELD_TAG = 0x0001;            // ZIP64 Extra Field 태그
    private static final long ZIP64_MAGIC = 0xFFFFFFFFL;                // ZIP64 여부 판단 기준값
    private static final int EOCD_MIN_SIZE = 22;                        // EOCD 최소 크기 (바이트)
    private static final int ZIP64_EOCD_LOCATOR_SIZE = 20;              // ZIP64 EOCD Locator 크기 (바이트)

    // 인스턴스 생성 방지
    private ZipParserUtils() {}

    /**
     * ZIP 엔트리명 바이트 배열을 적절한 charset으로 디코딩한다.
     *
     * <p>ZIP 스펙상 General Purpose Bit Flag 비트 11 = 1이면 UTF-8.
     * 비트 11 = 0인 경우 인코딩 미지정이므로, strict UTF-8 디코딩을 먼저 시도하고
     * 실패하면 CP949로 폴백한다. 한국어 CP949 바이트(0xB0~0xC8 선두)는
     * UTF-8 규칙상 유효한 선두 바이트가 아니므로 실패하여 CP949로 올바르게 처리된다.</p>
     *
     * @param bytes 파일명 바이트 배열
     * @param flag  General Purpose Bit Flag
     * @return 디코딩된 파일명 문자열
     */
    private static String decodeZipEntryName(byte[] bytes, int flag) {
        if ((flag & 0x0800) != 0) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
        try {
            StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (CharacterCodingException e) {
            return new String(bytes, Charset.forName("CP949"));
        }
    }

    /**
     * EOCD 위치를 탐색한다.
     * 파일 맨 끝에서 역방향으로 탐색하여 EOCD 시그니처를 찾는다.
     * @param raf 파일 랜덤 액세스 객체
     * @return EOCD 위치 (바이트 오프셋), 찾지 못하면 -1
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static long findEOCD(RandomAccessFile raf) throws IOException {
        long fileLength = raf.length();
        // EOCD는 파일 맨 끝에 위치하므로 끝에서부터 역방향으로 탐색
        // ZIP 스펙상 EOCD 코멘트 최대 크기(65535바이트) + EOCD 최소 크기(22바이트) 범위 내에서만 탐색
        long searchStart = Math.max(0, fileLength - EOCD_MIN_SIZE - 65535);
        for (long i = fileLength - EOCD_MIN_SIZE; i >= searchStart; i--) {
            raf.seek(i);
            // ZIP 파일은 리틀 엔디안이므로 reverseBytes로 변환하여 시그니처 비교
            int sig = Integer.reverseBytes(raf.readInt());
            if (sig == EOCD_SIGNATURE) {
                logger.debug("EOCD 발견, 오프셋: {}", i);
                return i; // EOCD 시그니처를 찾으면 해당 오프셋 반환
            }
        }
        logger.debug("EOCD 탐색 실패, 탐색 범위: {} ~ {}", searchStart, fileLength - EOCD_MIN_SIZE);
        return -1; // EOCD를 찾지 못하면 -1 반환
    }

    /**
     * ZIP64 EOCD Locator 여부를 확인한다.
     * EOCD 바로 앞에 ZIP64 EOCD Locator 시그니처가 있으면 ZIP64로 판단한다.
     * @param raf 파일 랜덤 액세스 객체
     * @param eocdPos EOCD 위치 (바이트 오프셋)
     * @return ZIP64 여부
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static boolean isZip64EOCD(RandomAccessFile raf, long eocdPos) throws IOException {
        // ZIP64 EOCD Locator는 EOCD 바로 앞 20바이트에 위치
        long locatorPos = eocdPos - ZIP64_EOCD_LOCATOR_SIZE;
        // Locator 위치가 음수면 ZIP64가 아님
        if (locatorPos < 0) {
            logger.debug("ZIP64 EOCD Locator 위치가 음수, ZIP64 아님");
            return false;
        }
        raf.seek(locatorPos);
        // ZIP64 EOCD Locator 시그니처(0x07064b50) 확인
        int sig = Integer.reverseBytes(raf.readInt());
        boolean isZip64 = sig == ZIP64_EOCD_LOCATOR_SIGNATURE;
        logger.debug("ZIP64 EOCD Locator 시그니처 확인: {}", isZip64 ? "ZIP64" : "ZIP");
        return isZip64;
    }

    /**
     * ZIP64 EOCD를 파싱하여 디스크 번호를 추출한다.
     * ZIP64 EOCD Locator에서 ZIP64 EOCD 위치를 찾아 파싱한다.
     * @param raf 파일 랜덤 액세스 객체
     * @param eocdPos 일반 EOCD 위치 (ZIP64 EOCD Locator 탐색 기준점)
     * @param fileName 파일명 (로그 출력용)
     * @param result 파싱 결과를 담을 ZipValidationResult
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static void parseZip64EOCD(RandomAccessFile raf, long eocdPos, String fileName, ZipValidationResult result) throws IOException {
        // ZIP64 EOCD Locator는 EOCD 바로 앞 20바이트에 위치
        long locatorPos = eocdPos - ZIP64_EOCD_LOCATOR_SIZE;
        logger.debug("[{}] ZIP64 EOCD Locator 위치: {}", fileName, locatorPos);

        // Locator 시그니처(4바이트) 이후부터 읽기 시작
        raf.seek(locatorPos + 4);
        raf.skipBytes(4);                                                               // ZIP64 EOCD가 있는 디스크 번호 스킵
        long zip64EOCDOffset = Long.reverseBytes(raf.readLong());                       // ZIP64 EOCD 오프셋 (8바이트)
        logger.debug("[{}] ZIP64 EOCD 오프셋: {}", fileName, zip64EOCDOffset);

        // ZIP64 EOCD 위치로 이동 후 시그니처 검증
        raf.seek(zip64EOCDOffset);
        int sig = Integer.reverseBytes(raf.readInt());
        if (sig != ZIP64_EOCD_SIGNATURE) {
            logger.error("[{}] 유효하지 않은 ZIP64 EOCD 시그니처", fileName);
            return;
        }
        logger.debug("[{}] ZIP64 EOCD 시그니처 확인 완료", fileName);

        raf.skipBytes(8);                                                               // +4  ZIP64 EOCD 크기 필드 스킵 (8바이트)
        raf.skipBytes(2);                                                               // +12 만든 버전 스킵
        raf.skipBytes(2);                                                               // +14 필요 버전 스킵
        int diskNumber = Integer.reverseBytes(raf.readInt());                           // +16 디스크 번호 (4바이트)
        logger.debug("[{}] ZIP64 디스크 번호: {}", fileName, diskNumber);
        raf.skipBytes(4);                                                               // +20 CD 시작 디스크 번호 스킵
        raf.skipBytes(8);                                                               // +24 현재 디스크 엔트리 수 스킵 (8바이트)
        long totalEntries64 = Long.reverseBytes(raf.readLong());                        // +32 전체 엔트리 수 (8바이트)
        raf.skipBytes(8);                                                               // +40 CD 크기 스킵 (8바이트)
        long cdOffset = Long.reverseBytes(raf.readLong());                              // +48 CD 오프셋 (8바이트)
        logger.debug("[{}] ZIP64 CD 오프셋: {}", fileName, cdOffset);

        result.setDiskNumber(diskNumber);
        result.setEntryCount((int) Math.min(totalEntries64, Integer.MAX_VALUE));
        result.setCentralDirectoryOffset(cdOffset);
        result.setZip64(true);
        logger.info("[{}] ZIP64 EOCD 파싱 완료, 디스크 번호: {}", fileName, diskNumber);
    }

    /**
     * 일반 ZIP EOCD를 파싱하여 디스크 번호를 추출한다.
     * @param raf 파일 랜덤 액세스 객체
     * @param eocdPos EOCD 위치 (바이트 오프셋)
     * @param fileName 파일명 (로그 출력용)
     * @param result 파싱 결과를 담을 ZipValidationResult
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static void parseEOCD(RandomAccessFile raf, long eocdPos, String fileName, ZipValidationResult result) throws IOException {
        // 시그니처(4바이트) 이후부터 읽기 시작
        raf.seek(eocdPos + 4);
        logger.debug("[{}] EOCD 파싱 시작, 오프셋: {}", fileName, eocdPos);

        int diskNumber = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));      // +4  디스크 번호 (분할 ZIP 판단에 사용)
        logger.debug("[{}] 디스크 번호: {}", fileName, diskNumber);
        raf.skipBytes(2);                                                               // +6  CD 시작 디스크 번호 스킵
        raf.skipBytes(2);                                                               // +8  현재 디스크 엔트리 수 스킵
        int totalEntries = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));   // +10 전체 엔트리 수
        raf.skipBytes(4);                                                               // +12 CD 크기 스킵
        long cdOffset = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()));   // +16 CD 오프셋
        raf.skipBytes(2);                                                               // +20 코멘트 길이 스킵

        result.setDiskNumber(diskNumber);
        result.setEntryCount(totalEntries);
        result.setCentralDirectoryOffset(cdOffset);
        logger.info("[{}] EOCD 파싱 완료, 디스크 번호: {}, CD 오프셋: {}", fileName, diskNumber, cdOffset);
    }

    /**
     * ZIP 로컬 파일 헤더를 파싱하여 헤더 정보를 추출한다.
     * @param raf 파일 랜덤 액세스 객체
     * @param fileName 파일명 (로그 출력용)
     * @param result 파싱 결과를 담을 ZipValidationResult
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static void parseLocalFileHeader(RandomAccessFile raf, String fileName, ZipValidationResult result) throws IOException {

        int signature = Integer.reverseBytes(raf.readInt());
        logger.debug("[{}] 로컬 파일 헤더 시그니처: 0x{}", fileName, String.format("%08X", signature));
        if (signature != LOCAL_FILE_HEADER_SIGNATURE) {
            logger.error("[{}] 유효하지 않은 로컬 파일 헤더 시그니처: 0x{} (기대값: 0x04034B50) — 파일 손상 또는 잘못된 오프셋",
                    fileName, String.format("%08X", signature));
            throw new IOException("유효하지 않은 ZIP 파일 시그니처: 0x" + String.format("%08X", signature));
        }

        // ZIP 로컬 파일 헤더 구조 (ZIP 스펙 고정 순서, 리틀 엔디안)
        // reverseBytes: Java는 빅 엔디안, ZIP은 리틀 엔디안이므로 바이트 순서 변환 필요
        // toUnsignedInt/Long: Java의 short/int는 signed이므로 unsigned로 변환
        int version = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));           // 2바이트: 추출 필요 최소 버전
        int generalPurposeBitFlag = Short.toUnsignedInt(Short.reverseBytes(raf.readShort())); // 2바이트: 비트 플래그 (암호화/Data Descriptor 등)
        int compressionMethod = Short.toUnsignedInt(Short.reverseBytes(raf.readShort())); // 2바이트: 압축 방식 (0=무압축, 8=Deflate, 99=AES)
        long lastModifiedTime = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt())); // 4바이트: MS-DOS 형식 날짜+시간
        long crc32 = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()));         // 4바이트: 원본 데이터 CRC-32 (Data Descriptor면 0)
        long compressedSize = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt())); // 4바이트: 압축 크기 (ZIP64면 0xFFFFFFFF)
        long uncompressedSize = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt())); // 4바이트: 원본 크기 (ZIP64면 0xFFFFFFFF)
        int fileNameLength = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));    // 2바이트: 파일명 길이
        int extraFieldLength = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));  // 2바이트: Extra Field 길이

        byte[] fileNameBytes = new byte[fileNameLength];
        raf.readFully(fileNameBytes);
        result.setEntryName(decodeZipEntryName(fileNameBytes, generalPurposeBitFlag));
        logger.debug("[{}] 엔트리명: {}", fileName, result.getEntryName());

        result.setVersion(version);
        result.setGeneralPurposeBitFlag(generalPurposeBitFlag);
        result.setCompressionMethod(compressionMethod);
        result.setLastModifiedTime(lastModifiedTime);
        result.setCrc32(crc32);
        result.setCompressedSize(compressedSize);
        result.setUncompressedSize(uncompressedSize);
        result.setFileNameLength(fileNameLength);
        result.setExtraFieldLength(extraFieldLength);
        logger.debug("[{}] version: {}, compressionMethod: {}, crc32: {}, compressedSize: {}, uncompressedSize: {}",
                fileName, version, compressionMethod, crc32, compressedSize, uncompressedSize);

        // Extra Field 시작 위치 저장 (parseZip64ExtraField 호출 전에 저장해야 정확함)
        long extraFieldStart = raf.getFilePointer();

        // ZIP64 여부와 무관하게 항상 Extra Field 파싱
        boolean hasZip64Tag = parseZip64ExtraField(raf, extraFieldLength, compressedSize, uncompressedSize, result);

        // 0xFFFFFFFF이거나 Extra Field에 0x0001 태그 있으면 ZIP64
        boolean isZip64 = (compressedSize == ZIP64_MAGIC || uncompressedSize == ZIP64_MAGIC || hasZip64Tag);
        logger.debug("[{}] ZIP64 여부: {}", fileName, isZip64);

        // EOCD에서 이미 ZIP64로 판단된 경우 덮어쓰지 않음
        if (result.isZip64() == null || !result.isZip64()) {
            result.setZip64(isZip64);
        }

        if (isZip64) {
            logger.info("[{}] ZIP64 파일 감지", fileName);
        } else {
            logger.info("[{}] ZIP 로컬 헤더 파싱 완료", fileName);
        }

        // Extra Field 전체 읽기
        raf.seek(extraFieldStart);
        byte[] extraFieldBytes = new byte[extraFieldLength];
        raf.readFully(extraFieldBytes);
        result.setExtraField(extraFieldBytes);
        logger.debug("[{}] Extra Field 읽기 완료, 길이: {}", fileName, extraFieldLength);

        // 압축 데이터 시작 오프셋 저장 (extra field 끝 = 압축 데이터 시작)
        result.setDataOffset(raf.getFilePointer());
    }

    /**
     * Extra Field에서 ZIP64 확장 블록(태그 0x0001)을 찾아 파싱한다.
     *
     * <p>ZIP64에서는 로컬 헤더의 compressedSize / uncompressedSize 필드가 0xFFFFFFFF일 때
     * 실제 값이 Extra Field의 ZIP64 블록에 기록된다. 이 메서드는 0xFFFFFFFF인 필드에 대해서만
     * Extra Field 값을 읽어 result에 덮어쓴다.</p>
     *
     * <p>Extra Field는 여러 블록(태그+크기+데이터)이 연속으로 올 수 있어 순차 탐색이 필요하다.</p>
     *
     * @param raf                    파일 랜덤 액세스 객체
     * @param extraFieldLength       Extra Field 전체 길이 (바이트)
     * @param originalCompressedSize 로컬 헤더에서 읽은 압축 크기 (0xFFFFFFFF이면 ZIP64)
     * @param originalUncompressedSize 로컬 헤더에서 읽은 원본 크기 (0xFFFFFFFF이면 ZIP64)
     * @param result                 파싱 결과를 담을 ZipValidationResult
     * @return ZIP64 태그(0x0001)가 존재하면 true
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static boolean parseZip64ExtraField(RandomAccessFile raf, int extraFieldLength,
                                               long originalCompressedSize, long originalUncompressedSize,
                                               ZipValidationResult result) throws IOException {
        String fileName = result.getFileName();
        int bytesRead = 0;
        boolean hasZip64Tag = false;
        logger.debug("[{}] ZIP64 Extra Field 파싱 시작, 전체 길이: {}", fileName, extraFieldLength);

        while (bytesRead < extraFieldLength) {
            int tag = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
            int size = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
            bytesRead += 4;
            logger.debug("[{}] Extra Field 태그: 0x{}, 크기: {}", fileName, String.format("%04X", tag), size);

            if (tag == ZIP64_EXTRA_FIELD_TAG) {
                hasZip64Tag = true;
                if (size == 0) {
                    logger.debug("[{}] ZIP64 태그 존재하지만 크기 0, 스킵", fileName);
                    bytesRead += size;
                    continue;
                }
                if (size < 8) {
                    throw new IOException("ZIP64 Extra Field 크기 오류");
                }
                if (originalUncompressedSize == ZIP64_MAGIC) {
                    result.setUncompressedSize(Long.reverseBytes(raf.readLong()));
                    logger.debug("[{}] ZIP64 원본 크기: {}", fileName, result.getUncompressedSize());
                }
                if (originalCompressedSize == ZIP64_MAGIC) {
                    result.setCompressedSize(Long.reverseBytes(raf.readLong()));
                    logger.debug("[{}] ZIP64 압축 크기: {}", fileName, result.getCompressedSize());
                }
                logger.debug("[{}] ZIP64 Extra Field 파싱 완료", fileName);
                break;
            } else {
                raf.skipBytes(size);
                logger.debug("[{}] ZIP64 태그 아님, 스킵: {} 바이트", fileName, size);
            }
            bytesRead += size;
        }
        return hasZip64Tag;
    }

    /**
     * 현재 RAF 위치부터 압축 데이터를 읽어 CRC-32를 계산한다.
     *
     * <p>Deflate(method=8)는 {@link java.util.zip.Inflater}를 raw deflate 모드({@code true})로
     * 생성해 스트리밍 방식으로 압축 해제하면서 CRC를 누적한다.
     * Stored(method=0)는 그대로 읽어서 CRC를 누적한다.</p>
     *
     * @param raf               현재 위치가 압축 데이터 시작인 RAF
     * @param compressedSize    읽을 압축 데이터 크기 (bytes)
     * @param uncompressedSize  압축 해제 후 예상 크기 (Deflate 종료 조건 판단용)
     * @param compressionMethod 압축 방식 (0=Stored, 8=Deflate)
     * @param fileName          로그용 파일명
     * @return 계산된 CRC-32 값
     * @throws IOException 지원하지 않는 압축 방식이거나 압축 해제 실패 시
     */
    public static long calculateCRC32(RandomAccessFile raf, long compressedSize, long uncompressedSize,
                                      int compressionMethod, String fileName) throws IOException {
        // Data Descriptor 사용 파일 (크기가 0인 경우) CRC 계산 불가
        if (compressedSize == 0 || uncompressedSize == 0) {
            logger.debug("[{}] Data Descriptor 사용 파일, CRC 계산 스킵", fileName);
            throw new IOException("Data Descriptor 사용 파일은 CRC 계산 불가");
        }

        CRC32 crc = new CRC32();

        if (compressionMethod == 0) {
            // 무압축: 데이터를 그대로 읽어서 CRC 계산 (스트리밍 방식)
            logger.debug("[{}] 무압축 파일, 데이터 크기: {}", fileName, compressedSize);
            byte[] buffer = new byte[8192];
            long remaining = compressedSize;

            while (remaining > 0) {
                int toRead = (int) Math.min(buffer.length, remaining);
                int read = raf.read(buffer, 0, toRead);
                if (read == -1) break;
                crc.update(buffer, 0, read);
                remaining -= read;
            }
        } else if (compressionMethod == 8) {
            // Deflate 압축: 스트리밍 방식으로 압축 해제하면서 CRC 계산
            logger.debug("[{}] Deflate 압축, 압축 크기: {}, 원본 크기: {}", fileName, compressedSize, uncompressedSize);

            Inflater inflater = new Inflater(true); // raw deflate
            byte[] inputBuffer = new byte[8192];
            byte[] outputBuffer = new byte[8192];
            long remainingCompressed = compressedSize;

            try {
                while (remainingCompressed > 0 || !inflater.finished()) {
                    // 압축 데이터 읽기
                    if (inflater.needsInput() && remainingCompressed > 0) {
                        int toRead = (int) Math.min(inputBuffer.length, remainingCompressed);
                        int read = raf.read(inputBuffer, 0, toRead);
                        if (read == -1) break;
                        inflater.setInput(inputBuffer, 0, read);
                        remainingCompressed -= read;
                    }

                    // 압축 해제 및 CRC 계산
                    int decompressed = inflater.inflate(outputBuffer);
                    if (decompressed > 0) {
                        crc.update(outputBuffer, 0, decompressed);
                    }

                    if (inflater.finished()) {
                        break;
                    }
                }
            } catch (Exception e) {
                logger.error("[{}] 압축 해제 실패: {}", fileName, e.getMessage());
                throw new IOException("압축 해제 실패: " + e.getMessage());
            } finally {
                inflater.end();
            }
        } else {
            throw new IOException("지원하지 않는 압축 방식: " + compressionMethod);
        }

        long calculatedCrc = crc.getValue();
        logger.debug("[{}] 계산된 CRC-32: {}", fileName, calculatedCrc);
        return calculatedCrc;
    }

    /**
     * Central Directory에서 특정 엔트리의 압축 크기, 원본 크기, CRC-32를 읽어온다.
     *
     * <p>Data Descriptor 파일(General Purpose Bit Flag 비트 3 = 1)은 로컬 헤더에
     * compressedSize / uncompressedSize / CRC가 0으로 기록되므로, Central Directory에서
     * 실제 값을 보완해야 한다. 일부 Mac/Windows 툴도 로컬 헤더에 0을 기록하는 경우가 있다.</p>
     *
     * <p>ZIP64 엔트리는 CD 내 Extra Field에 실제 크기가 있으므로 추가로 파싱한다.</p>
     *
     * @param raf        파일 랜덤 액세스 객체
     * @param cdOffset   Central Directory 시작 오프셋 (EOCD에서 읽은 값)
     * @param entryName  찾을 엔트리 이름 (로컬 헤더에서 읽은 entryName과 동일해야 함)
     * @param fileName   로그용 파일명
     * @return {@code [compressedSize, uncompressedSize, crc32]} 순서의 long 배열
     * @throws IOException 엔트리를 찾을 수 없거나 파일 읽기 오류 발생 시
     */
    public static long[] readSizeFromCentralDirectory(RandomAccessFile raf, long cdOffset,
                                                      String entryName, String fileName) throws IOException {
        raf.seek(cdOffset);

        // Central Directory는 여러 엔트리가 순서대로 나열됨 — 원하는 엔트리를 찾을 때까지 순차 탐색
        while (true) {
            int sig = Integer.reverseBytes(raf.readInt());
            if (sig != CENTRAL_DIRECTORY_SIGNATURE) {
                break; // Central Directory 시그니처가 아니면 끝
            }

            // Central Directory Header 구조 (ZIP 스펙 고정 순서)
            // 목적: 엔트리 이름 찾기 + 압축/원본 크기 읽기 (Data Descriptor 파일의 경우 로컬 헤더에 0으로 기록되어 있어 여기서 읽어야 함)
            raf.skipBytes(2); // version made by (만든 도구 버전)
            raf.skipBytes(2); // version needed (추출 필요 최소 버전)
            int cdFlag = Short.toUnsignedInt(Short.reverseBytes(raf.readShort())); // general purpose bit flag
            raf.skipBytes(2); // compression method
            raf.skipBytes(2); // last mod time
            raf.skipBytes(2); // last mod date
            long crc32 = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt())); // crc32

            long compressedSize = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()));   // 압축 크기 (ZIP64면 0xFFFFFFFF)
            long uncompressedSize = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt())); // 원본 크기 (ZIP64면 0xFFFFFFFF)

            int fileNameLen = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));    // 파일명 길이
            int extraFieldLen = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));  // Extra Field 길이
            int fileCommentLen = Short.toUnsignedInt(Short.reverseBytes(raf.readShort())); // 코멘트 길이

            raf.skipBytes(2); // disk number start (분할 시작 디스크 번호)
            raf.skipBytes(2); // internal file attributes
            raf.skipBytes(4); // external file attributes (파일 권한 등)
            raf.skipBytes(4); // relative offset of local header (로컬 헤더 위치, 여기선 불필요)

            // 파일명 읽기
            byte[] nameBytes = new byte[fileNameLen];
            raf.readFully(nameBytes);
            String name = decodeZipEntryName(nameBytes, cdFlag);

            if (name.equals(entryName)) {
                // ZIP64: 0xFFFFFFFF이면 Central Directory Extra Field에서 실제 크기 읽기
                if (compressedSize == ZIP64_MAGIC || uncompressedSize == ZIP64_MAGIC) {
                    int bytesRead = 0;
                    while (bytesRead < extraFieldLen) {
                        int tag = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
                        int size = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
                        bytesRead += 4;
                        if (tag == ZIP64_EXTRA_FIELD_TAG) {
                            if (uncompressedSize == ZIP64_MAGIC && size >= 8) {
                                uncompressedSize = Long.reverseBytes(raf.readLong());
                                size -= 8;
                            }
                            if (compressedSize == ZIP64_MAGIC && size >= 8) {
                                compressedSize = Long.reverseBytes(raf.readLong());
                            }
                            break;
                        } else {
                            raf.skipBytes(size);
                        }
                        bytesRead += size;
                    }
                }
                logger.debug("[{}] Central Directory에서 엔트리 찾음: {}, 압축 크기: {}, 원본 크기: {}, CRC32: {}",
                            fileName, name, compressedSize, uncompressedSize, crc32);
                return new long[]{compressedSize, uncompressedSize, crc32};
            }

            // 다음 엔트리로 이동
            raf.skipBytes(extraFieldLen + fileCommentLen);
        }

        throw new IOException("Central Directory에서 엔트리를 찾을 수 없음: " + entryName);
    }

    /**
     * Central Directory에서 첫 번째 파일 엔트리(디렉토리 제외)의 로컬 헤더 오프셋을 반환한다.
     *
     * <p>반환값으로 두 가지 실패 케이스를 구분한다:</p>
     * <ul>
     *   <li>{@code -1}: CD 엔트리는 존재하지만 전부 디렉토리 → 빈 ZIP (정상이지만 검증 불가)</li>
     *   <li>{@code -2}: CD 시그니처를 하나도 읽지 못함 → CD 손상 또는 부재</li>
     * </ul>
     *
     * @param raf      파일 랜덤 액세스 객체
     * @param cdOffset Central Directory 시작 오프셋
     * @param fileName 로그용 파일명
     * @return 첫 번째 파일 엔트리의 로컬 헤더 오프셋, 디렉토리만 있으면 -1, CD 손상이면 -2
     * @throws IOException 파일 읽기 오류 발생 시
     */
    public static long findFirstFileLocalHeaderOffset(RandomAccessFile raf, long cdOffset, String fileName) throws IOException {
        raf.seek(cdOffset);
        boolean foundAnyEntry = false;
        while (true) {
            int sig = Integer.reverseBytes(raf.readInt());
            if (sig != CENTRAL_DIRECTORY_SIGNATURE) break;
            foundAnyEntry = true;

            raf.skipBytes(2); // version made by
            raf.skipBytes(2); // version needed
            raf.skipBytes(2); // general purpose bit flag
            raf.skipBytes(2); // compression method
            raf.skipBytes(2); // last mod time
            raf.skipBytes(2); // last mod date
            raf.skipBytes(4); // crc32
            raf.skipBytes(4); // compressed size
            raf.skipBytes(4); // uncompressed size

            int fileNameLen    = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
            int extraFieldLen  = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));
            int fileCommentLen = Short.toUnsignedInt(Short.reverseBytes(raf.readShort()));

            raf.skipBytes(2); // disk number start
            raf.skipBytes(2); // internal file attributes
            raf.skipBytes(4); // external file attributes
            long localHeaderOffset = Integer.toUnsignedLong(Integer.reverseBytes(raf.readInt()));

            byte[] nameBytes = new byte[fileNameLen];
            raf.readFully(nameBytes);
            String name = new String(nameBytes, StandardCharsets.UTF_8);

            raf.skipBytes(extraFieldLen + fileCommentLen);

            if (!name.endsWith("/")) {
                logger.debug("[{}] CD에서 첫 번째 파일 엔트리 찾음: {}, 로컬 헤더 오프셋: {}", fileName, name, localHeaderOffset);
                return localHeaderOffset;
            }
        }

        if (foundAnyEntry) {
            logger.warn("[{}] CD에 디렉토리 엔트리만 존재 — 파일이 없는 ZIP", fileName);
            return -1; // 디렉토리만 있는 정상 ZIP
        } else {
            logger.warn("[{}] CD 시그니처를 찾을 수 없음 — CD 손상 또는 부재", fileName);
            return -2; // CD 자체가 없거나 손상
        }
    }

    /**
     * Zip4j를 사용하여 암호화된 ZIP 파일의 CRC-32를 계산한다.
     * @param filePath ZIP 파일 경로
     * @param entryName 엔트리 이름
     * @param password 비밀번호
     * @param fileName 로그용 파일명
     * @return 계산된 CRC-32 값
     * @throws IOException 파일 읽기 또는 압축 해제 오류 발생 시
     */
    public static long calculateEncryptedCRC32(String filePath, String entryName, String password, String fileName) throws IOException {
        ZipFile zipFile;
        try {
            zipFile = new ZipFile(filePath);
        } catch (Exception e) {
            // ZIP 파일 열기 실패 → 포맷 오류 (비밀번호 문제 아님)
            logger.warn("[{}] ZIP 파일 열기 실패: {}", fileName, e.getMessage());
            throw new IOException("ZIP 파일 열기 실패: " + e.getMessage(), e);
        }

        try (ZipFile zf = zipFile) {
            if (zf.isEncrypted()) {
                zf.setPassword(password.toCharArray());
            }

            FileHeader fileHeader = zf.getFileHeader(entryName);
            if (fileHeader == null) {
                // 엔트리 미발견 → 포맷 오류 (비밀번호 문제 아님)
                logger.warn("[{}] 엔트리를 찾을 수 없음: {}", fileName, entryName);
                throw new IOException("엔트리를 찾을 수 없음: " + entryName);
            }

            CRC32 crc = new CRC32();
            byte[] buffer = new byte[8192];
            try (InputStream is = zf.getInputStream(fileHeader)) {
                int read;
                while ((read = is.read(buffer)) != -1) {
                    crc.update(buffer, 0, read);
                }
            } catch (Exception e) {
                // 스트림 읽기 실패 → 비밀번호 오류로 간주 (복호화 실패)
                logger.debug("[{}] 복호화 실패 (비밀번호 오류로 간주): {}", fileName, e.getMessage());
                throw new WrongPasswordException("비밀번호 오류 또는 복호화 실패: " + e.getMessage(), e);
            }

            long calculatedCrc = crc.getValue();
            logger.debug("[{}] 암호화 파일 CRC-32 계산 완료: {}", fileName, calculatedCrc);
            return calculatedCrc;
        }
    }
}
