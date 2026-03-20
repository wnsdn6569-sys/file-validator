package com.mesim.filevalidator.model;

/**
 * ZIP 파일 검증 결과를 담는 DTO 클래스.
 * 파서와 체커들이 검증한 결과를 하나의 객체에 취합하는 역할.
 * Boolean 타입 필드는 null이면 미체크, true/false면 체크 완료를 의미한다.
 */
public class ZipValidationResult implements ValidationResult {

    // ===================== 파일 식별 =====================
    private String fileName;            // 파일명
    private String extension;           // 확장자
    private String filePath;            // 파일 경로 (7z 분할이면 마지막 파트 경로)

    // ===================== 로컬 파일 헤더 =====================
    private final int signature = 0x04034b50;   // 시그니처 - ZIP 로컬 파일 헤더 식별자, 항상 0x04034b50 고정
    private int version;                        // 버전 - 이 파일을 추출하는 데 필요한 최소 ZIP 스펙 버전
    private int generalPurposeBitFlag;          // General Purpose Bit Flag - 파일 속성 비트 플래그, 0번 비트가 1이면 암호화 (EncryptionChecker 사용)
    private int compressionMethod;              // 압축 방식 - 0: 무압축, 8: Deflate 등
    private long lastModifiedTime;              // 최종 수정 시간/날짜 - MS-DOS 형식의 날짜+시간
    private long crc32;                         // CRC-32 - 원본 파일 데이터의 체크섬, 깨짐 여부 판단 기준값 (CrcChecker 사용)
    private long compressedSize;                // 압축 크기 - 압축된 데이터의 크기(바이트), ZIP64이면 Extra Field에서 읽은 값
    private long uncompressedSize;              // 원본 크기 - 압축 해제 후 데이터의 크기(바이트), ZIP64이면 Extra Field에서 읽은 값
    private int fileNameLength;                 // 파일명 길이 - 아래 파일명 필드를 몇 바이트 읽을지 명시
    private int extraFieldLength;               // Extra Field 길이 - 아래 Extra Field 필드를 몇 바이트 읽을지 명시
    private String entryName;                   // 파일명 - 로컬 파일 헤더에 포함된 실제 파일명 문자열
    private byte[] extraField;                  // Extra Field - 추가 메타데이터 (ZIP64이면 실제 압축 크기/원본 크기 포함)

    // ===================== 검증 결과 =====================
    private Long calculatedCrc32;               // 실제 계산된 CRC-32 - 압축 데이터에서 직접 계산한 CRC-32 값 (null이면 미계산)
    private Boolean isZip64;                    // ZIP64 여부 (null: 미체크, true/false: 체크 완료)
    private Boolean hasDataDescriptor;          // Data Descriptor 사용 여부 (generalPurposeBitFlag 비트 3)
    private Boolean isEncrypted;                // 암호화 여부 (null: 미체크, true/false: 체크 완료)
    private Boolean isSplit;                    // 분할 여부 (null: 미체크, true/false: 체크 완료)
    private String splitType;                   // 분할 파일 형식 - "ZIP_SPLIT" / "7Z_SPLIT" (SplitChecker 사용)
    private Boolean isCorrupted;                // 깨짐 여부 (null: 미체크, true/false: 체크 완료)
    private String encryptionType;              // 암호화 방식 - "ZipCrypto" / "WinZip AES" 등 (EncryptionChecker 사용, 암호화 없으면 null)
    private boolean crcSkipped;                 // CRC 검증 스킵 여부 - 암호화 파일로 비밀번호 없어 CRC 계산 불가 시 true
    private boolean localSizeMismatch;          // 로컬 헤더 크기 불일치 여부 - 로컬 헤더의 compressedSize가 파일 구조상 불가능한 값일 때 true (Alzip 등 비표준 툴 버그)

    // ===================== EOCD =====================
    private int diskNumber;                     // 디스크 번호 - 0이면 단일 파일, 0보다 크면 분할 파일 (SplitChecker 사용)
    private int entryCount;                     // 전체 엔트리 수 - EOCD에서 읽은 값
    private long centralDirectoryOffset;        // Central Directory 시작 오프셋 - EOCD에서 읽은 값
    private long dataOffset;                    // 압축 데이터 시작 오프셋 - 로컬 파일 헤더 파싱 후 실제 데이터 위치

    public String getSplitType() { return splitType; }
    public void setSplitType(String splitType) { this.splitType = splitType; }

    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }

    public String getExtension() { return extension; }
    public void setExtension(String extension) { this.extension = extension; }

    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }

    public Boolean isZip64() { return isZip64; }
    public void setZip64(Boolean zip64) { isZip64 = zip64; }

    public Boolean isEncrypted() { return isEncrypted; }
    public void setEncrypted(Boolean encrypted) { isEncrypted = encrypted; }

    public Boolean isSplit() { return isSplit; }
    public void setSplit(Boolean split) { isSplit = split; }

    public Boolean isCorrupted() { return isCorrupted; }
    public void setCorrupted(Boolean corrupted) { isCorrupted = corrupted; }

    public Boolean hasDataDescriptor() { return hasDataDescriptor; }
    public void setHasDataDescriptor(Boolean hasDataDescriptor) { this.hasDataDescriptor = hasDataDescriptor; }

    public String getEncryptionType() { return encryptionType; }
    public void setEncryptionType(String encryptionType) { this.encryptionType = encryptionType; }

    public boolean isCrcSkipped() { return crcSkipped; }
    public void setCrcSkipped(boolean crcSkipped) { this.crcSkipped = crcSkipped; }

    public boolean isLocalSizeMismatch() { return localSizeMismatch; }
    public void setLocalSizeMismatch(boolean localSizeMismatch) { this.localSizeMismatch = localSizeMismatch; }

    public int getSignature() { return signature; }

    public int getVersion() { return version; }
    public void setVersion(int version) { this.version = version; }

    public int getGeneralPurposeBitFlag() { return generalPurposeBitFlag; }
    public void setGeneralPurposeBitFlag(int generalPurposeBitFlag) { this.generalPurposeBitFlag = generalPurposeBitFlag; }

    public int getCompressionMethod() { return compressionMethod; }
    public void setCompressionMethod(int compressionMethod) { this.compressionMethod = compressionMethod; }

    public long getLastModifiedTime() { return lastModifiedTime; }
    public void setLastModifiedTime(long lastModifiedTime) { this.lastModifiedTime = lastModifiedTime; }

    public long getCrc32() { return crc32; }
    public void setCrc32(long crc32) { this.crc32 = crc32; }

    public Long getCalculatedCrc32() { return calculatedCrc32; }
    public void setCalculatedCrc32(Long calculatedCrc32) { this.calculatedCrc32 = calculatedCrc32; }

    public long getCompressedSize() { return compressedSize; }
    public void setCompressedSize(long compressedSize) { this.compressedSize = compressedSize; }

    public long getUncompressedSize() { return uncompressedSize; }
    public void setUncompressedSize(long uncompressedSize) { this.uncompressedSize = uncompressedSize; }

    public int getFileNameLength() { return fileNameLength; }
    public void setFileNameLength(int fileNameLength) { this.fileNameLength = fileNameLength; }

    public int getExtraFieldLength() { return extraFieldLength; }
    public void setExtraFieldLength(int extraFieldLength) { this.extraFieldLength = extraFieldLength; }

    public String getEntryName() { return entryName; }
    public void setEntryName(String entryName) { this.entryName = entryName; }

    public byte[] getExtraField() { return extraField; }
    public void setExtraField(byte[] extraField) { this.extraField = extraField; }

    public int getDiskNumber() { return diskNumber; }
    public void setDiskNumber(int diskNumber) { this.diskNumber = diskNumber; }

    public int getEntryCount() { return entryCount; }
    public void setEntryCount(int entryCount) { this.entryCount = entryCount; }

    public long getCentralDirectoryOffset() { return centralDirectoryOffset; }
    public void setCentralDirectoryOffset(long centralDirectoryOffset) { this.centralDirectoryOffset = centralDirectoryOffset; }

    public long getDataOffset() { return dataOffset; }
    public void setDataOffset(long dataOffset) { this.dataOffset = dataOffset; }

    /**
     * 헤더 raw값 기준으로 암호화 여부를 판별한다.
     * enc 체커 실행 여부와 무관하게 동작한다.
     * - generalPurposeBitFlag 비트 0 = 1 → ZipCrypto
     * - compressionMethod = 99 → WinZip AES
     */
    public boolean isActuallyEncrypted() {
        return (generalPurposeBitFlag & 0x01) != 0 || compressionMethod == 99;
    }

    /**
     * 헤더 raw값 기준으로 분할 파일 여부를 판별한다.
     * split 체커 실행 여부와 무관하게 동작한다.
     * - diskNumber > 0 → WinZip 분할
     * - 파일명 .zip.NNN 패턴 → 7z 분할
     */
    public boolean isActuallySplit() {
        return diskNumber > 0 || (fileName != null && fileName.matches(".*\\.zip\\.\\d+$"));
    }

    @Override
    public String toString() {
        return "\nZipValidationResult {" +
                "\n  splitType='" + splitType + "'" +
                "\n  fileName='" + fileName + "'" +
                "\n  extension='" + extension + "'" +
                "\n  filePath='" + filePath + "'" +
                "\n  isZip64=" + isZip64 +
                "\n  isEncrypted=" + isEncrypted +
                "\n  isSplit=" + isSplit +
                "\n  isCorrupted=" + isCorrupted +
                "\n  hasDataDescriptor=" + hasDataDescriptor +
                "\n  signature=" + String.format("0x%08X", signature) +
                "\n  version=" + version +
                "\n  generalPurposeBitFlag=" + generalPurposeBitFlag +
                "\n  compressionMethod=" + compressionMethod +
                "\n  lastModifiedTime=" + lastModifiedTime +
                "\n  crc32=" + crc32 +
                "\n  calculatedCrc32=" + calculatedCrc32 +
                "\n  compressedSize=" + compressedSize +
                "\n  uncompressedSize=" + uncompressedSize +
                "\n  fileNameLength=" + fileNameLength +
                "\n  extraFieldLength=" + extraFieldLength +
                "\n  entryName='" + entryName + "'" +
                "\n  extraField=" + java.util.Arrays.toString(extraField) +
                "\n  diskNumber=" + diskNumber +
                "\n}";
    }
}
