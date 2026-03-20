package com.mesim.filevalidator;

import com.mesim.filevalidator.checker.ZipCrcChecker;
import com.mesim.filevalidator.checker.ZipEncryptionChecker;
import com.mesim.filevalidator.checker.ZipSplitChecker;
import com.mesim.filevalidator.config.AppConfig;
import com.mesim.filevalidator.exception.WrongPasswordException;
import com.mesim.filevalidator.model.ZipValidationResult;
import com.mesim.filevalidator.parser.ZipParser;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.ZipParameters;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.CompressionMethod;
import net.lingala.zip4j.model.enums.EncryptionMethod;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ZipParser + Checker 통합 테스트.
 * 테스트 ZIP 파일은 @BeforeAll에서 임시 디렉토리에 프로그래매틱하게 생성된다.
 * 하드코딩된 파일 경로 없이 어떤 환경에서도 실행 가능하다.
 */
public class ZipValidatorTest {

    private static Path testDir;
    private static final String PASSWORD = "test123!";

    private static String normalZipPath;
    private static String dataDescriptorZipPath;
    private static String corruptedZipPath;
    private static String encryptedAesZipPath;
    private static String encryptedZipCryptoPath;
    private static String winZipSplitZipPath;
    private static String sevenZipFirstPartPath;
    private static String sevenZipLastPartPath;

    @BeforeAll
    static void setup() throws IOException {
        testDir = Files.createTempDirectory("zip-validator-test-");
        Path sourceFile = testDir.resolve("test.txt");
        Files.write(sourceFile, generateContent(1024));

        normalZipPath          = createNormalZip(testDir.resolve("normal.zip"), sourceFile);
        dataDescriptorZipPath  = createDataDescriptorZip(testDir.resolve("data_descriptor.zip"), sourceFile);
        corruptedZipPath       = createCorruptedZip(testDir.resolve("corrupted.zip"), sourceFile);
        encryptedAesZipPath    = createEncryptedZip(testDir.resolve("encrypted_aes.zip"), sourceFile, EncryptionMethod.AES);
        encryptedZipCryptoPath = createEncryptedZip(testDir.resolve("encrypted_zipcrypto.zip"), sourceFile, EncryptionMethod.ZIP_STANDARD);

        // WinZip 분할: split size 최소 65536 bytes → 200KB 파일로 여러 파트 강제 생성
        Path largeFile = testDir.resolve("large.txt");
        Files.write(largeFile, generateContent(200 * 1024));
        winZipSplitZipPath = createWinZipSplit(testDir, largeFile);

        // 7z 분할
        String[] parts = create7zSplit(testDir, sourceFile);
        sevenZipFirstPartPath = parts[0];
        sevenZipLastPartPath  = parts[parts.length - 1];
    }

    @AfterAll
    static void cleanup() {
        try {
            Files.walk(testDir)
                 .sorted(Comparator.reverseOrder())
                 .map(Path::toFile)
                 .forEach(File::delete);
        } catch (IOException ignored) {}
    }

    // ======================== 테스트 ========================

    @Test
    void testNormalZip() throws IOException {
        ZipValidationResult result = parse(normalZipPath);
        result = (ZipValidationResult) new ZipEncryptionChecker().check(result);
        result = (ZipValidationResult) new ZipSplitChecker().check(result);
        result = (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertFalse(result.isEncrypted());
        assertFalse(result.isSplit());
        assertNull(result.getSplitType());
        assertFalse(result.hasDataDescriptor());
        assertNotNull(result.getCalculatedCrc32());
        assertEquals(result.getCrc32(), result.getCalculatedCrc32());
        assertFalse(result.isCorrupted());
    }

    @Test
    void testDataDescriptorZip() throws IOException {
        ZipValidationResult result = parse(dataDescriptorZipPath);
        result = (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertTrue(result.hasDataDescriptor());
        assertEquals(0L, result.getCrc32()); // Data Descriptor 파일은 로컬 헤더 CRC=0
        assertNotNull(result.getCalculatedCrc32());
        assertFalse(result.isCorrupted());
    }

    @Test
    void testCorruptedZip() throws IOException {
        ZipValidationResult result = parse(corruptedZipPath);
        result = (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertNotNull(result.getCalculatedCrc32());
        assertNotEquals(result.getCrc32(), result.getCalculatedCrc32());
        assertTrue(result.isCorrupted());
    }

    @Test
    void testEncryptedAesWithPassword() throws IOException {
        ZipValidationResult result = parse(encryptedAesZipPath);
        result = (ZipValidationResult) new ZipEncryptionChecker().check(result);
        result = (ZipValidationResult) new ZipCrcChecker(PASSWORD, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertTrue(result.isEncrypted());
        assertEquals(99, result.getCompressionMethod()); // WinZip AES method code
        assertNotNull(result.getCalculatedCrc32());
        assertEquals(result.getCrc32(), result.getCalculatedCrc32());
        assertFalse(result.isCorrupted());
    }

    @Test
    void testEncryptedAesWithoutPassword() throws IOException {
        ZipValidationResult result = parse(encryptedAesZipPath);
        result = (ZipValidationResult) new ZipEncryptionChecker().check(result);
        result = (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertTrue(result.isEncrypted());
        assertNull(result.getCalculatedCrc32()); // 비밀번호 없으면 CRC 계산 안 됨
    }

    @Test
    void testEncryptedAesWrongPassword() throws IOException {
        ZipValidationResult result = parse(encryptedAesZipPath);
        assertThrows(WrongPasswordException.class, () ->
            new ZipCrcChecker("wrong_password", AppConfig.DEFAULT_BUFFER_SIZE).check(result));
    }

    @Test
    void testEncryptedZipCrypto() throws IOException {
        ZipValidationResult result = parse(encryptedZipCryptoPath);
        result = (ZipValidationResult) new ZipEncryptionChecker().check(result);
        result = (ZipValidationResult) new ZipCrcChecker(PASSWORD, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertTrue(result.isEncrypted());
        assertNotEquals(99, result.getCompressionMethod()); // ZipCrypto는 method 99 아님
        assertNotEquals(0, result.getGeneralPurposeBitFlag() & 0x0001); // 암호화 비트 설정됨
        assertNotNull(result.getCalculatedCrc32());
        assertEquals(result.getCrc32(), result.getCalculatedCrc32());
        assertFalse(result.isCorrupted());
    }

    @Test
    void testWinZipSplit() throws IOException {
        ZipValidationResult result = parse(winZipSplitZipPath);
        result = (ZipValidationResult) new ZipSplitChecker().check(result);
        result = (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertTrue(result.isSplit());
        assertEquals("ZIP_SPLIT", result.getSplitType());
        assertTrue(result.getDiskNumber() > 0);
        assertNotNull(result.getCalculatedCrc32());
        assertEquals(result.getCrc32(), result.getCalculatedCrc32());
        assertFalse(result.isCorrupted());
    }

    @Test
    void test7zSplit() throws IOException {
        ZipValidationResult result = parse7z(sevenZipLastPartPath, sevenZipFirstPartPath);
        result = (ZipValidationResult) new ZipSplitChecker().check(result);
        result = (ZipValidationResult) new ZipCrcChecker(null, AppConfig.DEFAULT_BUFFER_SIZE).check(result);

        assertTrue(result.isSplit());
        assertEquals("7Z_SPLIT", result.getSplitType());
        assertNotNull(result.getCalculatedCrc32());
        assertEquals(result.getCrc32(), result.getCalculatedCrc32());
        assertFalse(result.isCorrupted());
    }

    // ======================== 유틸리티 ========================

    private static ZipValidationResult parse(String filePath) throws IOException {
        return new ZipParser().parse(filePath);
    }

    private static ZipValidationResult parse7z(String eocdFilePath, String firstPartPath) throws IOException {
        return new ZipParser().parse(eocdFilePath, firstPartPath);
    }

    private static byte[] generateContent(int size) {
        byte[] data = new byte[size];
        for (int i = 0; i < size; i++) data[i] = (byte) ('A' + (i % 26));
        return data;
    }

    /** STORED 방식 일반 ZIP 생성 (Data Descriptor 없음, CRC 헤더에 직접 기록) */
    private static String createNormalZip(Path outPath, Path sourceFile) throws IOException {
        byte[] content = Files.readAllBytes(sourceFile);
        CRC32 crc = new CRC32();
        crc.update(content);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(outPath))) {
            ZipEntry entry = new ZipEntry(sourceFile.getFileName().toString());
            entry.setMethod(ZipEntry.STORED);
            entry.setCrc(crc.getValue());
            entry.setSize(content.length);
            entry.setCompressedSize(content.length);
            zos.putNextEntry(entry);
            zos.write(content);
            zos.closeEntry();
        }
        return outPath.toString();
    }

    /** DEFLATED + size/crc 미설정 → Java가 Data Descriptor 자동 사용 (generalPurposeBitFlag bit 3 = 1) */
    private static String createDataDescriptorZip(Path outPath, Path sourceFile) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(outPath))) {
            zos.setMethod(ZipOutputStream.DEFLATED);
            zos.putNextEntry(new ZipEntry(sourceFile.getFileName().toString()));
            zos.write(Files.readAllBytes(sourceFile));
            zos.closeEntry();
        }
        return outPath.toString();
    }

    /** 일반 ZIP을 생성한 뒤 로컬 파일 헤더의 CRC-32 필드(오프셋 14)를 오염시킴 */
    private static String createCorruptedZip(Path outPath, Path sourceFile) throws IOException {
        createNormalZip(outPath, sourceFile);
        try (RandomAccessFile raf = new RandomAccessFile(outPath.toFile(), "rw")) {
            raf.seek(14);
            raf.write(new byte[]{(byte)0xEF, (byte)0xBE, (byte)0xAD, (byte)0xDE}); // 0xDEADBEEF LE
        }
        return outPath.toString();
    }

    /** zip4j로 암호화 ZIP 생성 (EncryptionMethod.AES 또는 ZIP_STANDARD) */
    private static String createEncryptedZip(Path outPath, Path sourceFile, EncryptionMethod method) throws IOException {
        ZipParameters params = new ZipParameters();
        params.setEncryptFiles(true);
        params.setEncryptionMethod(method);
        if (method == EncryptionMethod.AES) {
            params.setAesKeyStrength(AesKeyStrength.KEY_STRENGTH_256);
        }
        try (ZipFile zf = new ZipFile(outPath.toFile(), PASSWORD.toCharArray())) {
            zf.addFile(sourceFile.toFile(), params);
        }

        // zip4j AES는 로컬 헤더 CRC=0으로 기록하지만 실제 WinZip AES는 CRC를 포함
        // 실제 동작과 동일하게 맞추기 위해 로컬 헤더 CRC 필드(오프셋 14)를 실제 CRC로 패치
        // AES 복호화는 HMAC 기반이라 CRC 필드 변경이 복호화에 영향 없음
        if (method == EncryptionMethod.AES) {
            byte[] content = Files.readAllBytes(sourceFile);
            CRC32 crc = new CRC32();
            crc.update(content);
            long crcVal = crc.getValue();
            try (RandomAccessFile raf = new RandomAccessFile(outPath.toFile(), "rw")) {
                raf.seek(14);
                raf.write((int)( crcVal        & 0xFF));
                raf.write((int)((crcVal >>  8) & 0xFF));
                raf.write((int)((crcVal >> 16) & 0xFF));
                raf.write((int)((crcVal >> 24) & 0xFF));
            }
        }
        return outPath.toString();
    }

    /** zip4j로 WinZip 분할 ZIP 생성 (.z01, .z02, ..., .zip) */
    private static String createWinZipSplit(Path dir, Path sourceFile) throws IOException {
        File zipFile = dir.resolve("split_winzip.zip").toFile();
        // STORE 압축: 압축 안 하면 원본 크기(200KB) 그대로 → 64KB 파트 여러 개 생성 보장
        ZipParameters params = new ZipParameters();
        params.setCompressionMethod(CompressionMethod.STORE);
        try (ZipFile zf = new ZipFile(zipFile)) {
            zf.createSplitZipFile(Collections.singletonList(sourceFile.toFile()), params, true, 65536L);
        }
        return zipFile.getPath();
    }

    /** 표준 ZIP을 메모리에 생성한 뒤 3개 파트(.zip.001~.zip.003)로 분할 */
    private static String[] create7zSplit(Path dir, Path sourceFile) throws IOException {
        byte[] content = Files.readAllBytes(sourceFile);
        CRC32 crc = new CRC32();
        crc.update(content);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            ZipEntry entry = new ZipEntry(sourceFile.getFileName().toString());
            entry.setMethod(ZipEntry.STORED);
            entry.setCrc(crc.getValue());
            entry.setSize(content.length);
            entry.setCompressedSize(content.length);
            zos.putNextEntry(entry);
            zos.write(content);
            zos.closeEntry();
        }

        byte[] zipBytes = baos.toByteArray();
        int numParts = 3;
        int chunkSize = (zipBytes.length + numParts - 1) / numParts;
        String[] paths = new String[numParts];
        for (int i = 0; i < numParts; i++) {
            int start = i * chunkSize;
            int end = Math.min(start + chunkSize, zipBytes.length);
            Path partPath = dir.resolve(String.format("split_7z.zip.%03d", i + 1));
            Files.write(partPath, Arrays.copyOfRange(zipBytes, start, end));
            paths[i] = partPath.toString();
        }
        return paths;
    }
}
