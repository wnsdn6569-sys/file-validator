# FileValidator

압축 파일 검증 도구 - 로컬 파일 헤더 파싱, 암호화/분할/손상 확인

## 지원 형식
| 형식 | 확장자 |
|------|--------|
| ZIP | `.zip`, `.z01~.zNN`, `.zip.001~.zip.00N` |

> 파일 형식은 확장자로 판별합니다. 확장자가 없거나 다른 형식으로 변경된 파일은 스킵됩니다.

## 주요 기능

- **로컬 파일 헤더 파싱**: 압축 파일 구조 분석 및 메타데이터 추출
- **암호화 탐지**: ZipCrypto (Traditional PKWARE), WinZip AES 등 압축 파일 암호화 여부 확인
- **분할 파일 감지**: WinZip (.z01), 7-Zip (.zip.001) 등 압축 파일 분할 여부 확인
- **손상 확인**: CRC-32 체크섬을 통한 파일 무결성 검증

## 시스템 요구사항

- Java 8 이상

## 설정

`config.properties` 파일에서 활성화할 확장자 및 기능을 설정합니다. 스크립트와 같은 디렉토리에 위치해야 합니다.

```properties
# 검증할 확장자 목록 (콤마로 구분)
# 지원 값: zip
handlers=zip

# 검증할 기능 목록 (콤마로 구분)
# 지원 값: enc,split,check
checkers=enc,split,check

# CRC 계산 시 사용할 버퍼 크기 (bytes, 기본값: 8192)
# 크게 설정할수록 I/O 횟수가 줄어 속도가 빨라지나 메모리 사용량이 늘어남
buffer.size=

# 병렬 처리 스레드 수 (기본값: CPU 코어 수)
# 코어 수보다 높게 설정하면 컨텍스트 스위칭 오버헤드로 오히려 느려질 수 있음
threads=
```

- 설정 파일이 없거나 읽기 실패 시 오류 종료 (Exit Code 1)
- `handlers` 또는 `checkers` 미설정 시 오류 종료 (Exit Code 1)
- 지원하지 않는 확장자 또는 기능 값 입력 시 오류 종료 (Exit Code 1)
- 기능을 일부만 지정하면 해당 기능만 실행
- `enc`, `split`은 독립적으로 동작 (서로 영향 없음)
- `check` 활성화 시 암호화 파일은 비밀번호 없이 CRC 계산 불가 → PASS 처리 (Exit Code 3)
- `check` 활성화 시 `enc` 없으면 암호화 파일 → Error (CRC 검사 불가)
- `check` 활성화 시 `split` 없으면 분할 파일 → Error (CRC 검사 불가)
- `buffer.size` 미설정 시 기본값 8192 사용
- `threads` 미설정 시 CPU 코어 수 사용 (모든 파일 병렬 처리)

## 사용 방법

### 쉘 스크립트 사용

```bash
./validate.sh <path1> [path2] ...
```

파일, 폴더, 혼합 등 여러 경로를 한 번에 지정할 수 있습니다.

**예시:**

```bash
# 압축 파일 검증
./validate.sh /path/to/file.zip

# 7z 분할 압축 파일 검증 (반드시 첫 번째 파트 .zip.001 지정)
./validate.sh /path/to/archive.zip.001

# 폴더 대상 검증 (모든 압축 파일)
./validate.sh /path/to/directory

# 여러 경로 동시 지정 (파일/폴더 혼합 가능)
./validate.sh /path/to/file.zip /path/to/directory /path/to/archive.zip.001
```

- 존재하지 않는 경로, 지원하지 않는 형식, 검증 중 예외는 Error로 집계하고 나머지 경로 계속 처리
- 설정 오류(config.properties 없음/잘못된 값 등)만 즉시 종료 (Exit Code 1)
- 최종 Exit Code는 가장 심각한 결과 사용 (CORRUPTED > ERROR > VALID)

**출력 채널:**

| 채널 | 내용 | 목적지 |
|------|------|--------|
| stdout | 파싱/체커 상세 로그, JSON 검증 결과, 결과 테이블 | `validate.log` (파일에만) |
| stderr | `[N] [OK/PASS/ERROR/CORRUPTED]` 진행 상황, `완료` | 터미널 (실시간) |

**로그 파일:**

검증 상세 로그(파싱/체커 과정)와 JSON 결과는 `validate.log`에 기록됩니다.
- 실행할 때마다 로그에 추가 기록
- 시작 시간, 대상 경로 포함
- 로그 파일 위치: `./validate.log` (스크립트와 같은 디렉토리)

**아카이브 로그:**

ERROR 또는 CORRUPTED 파일의 로그는 `archive/` 폴더에 파일명으로 별도 저장됩니다.
- 위치: `./archive/{파일명}.log` (스크립트와 같은 디렉토리)
- `validate.log`에 기록되는 내용과 동일하며, 해당 파일 로그만 포함
- 재실행 시 기존 파일에 누적 기록

**터미널 출력 (진행 상황):**

각 파일 처리 결과가 실시간으로 표시됩니다.
- `[→]`: 해당 파일 처리 시작
- `[OK]`: 설정된 검증 모두 통과
- `[PASS]`: 암호화 파일로 CRC 검증 불가, 나머지 검증 통과
- `[CORRUPTED]`: CRC 불일치 (파일 손상)
- `[ERROR]`: 지원하지 않는 형식, 파싱 실패, checker 의존성 위반 등

```
[→] WinZipEncrypted.zip
[1] [PASS] WinZipEncrypted.zip
[→] 7ZipSplit.zip
[2] [OK] 7ZipSplit.zip
...
[21] [CORRUPTED] CorruptedFile.zip
[22] [ERROR] UnsupportedFile.rar
[23] [OK] NormalFile.zip
완료
```

## 로그 확인

검증 결과는 `validate.log`에 JSON 형식으로 기록됩니다. 모든 필드는 항상 출력되며, 해당되지 않는 경우 null로 출력됩니다.

모든 파일 처리 완료 후 로그 파일에 아래와 같은 결과 테이블이 출력됩니다.

```
[검증 결과 요약] 2026-03-20 18:11
================================================================
 No | 파일명                    | 암호화 | 분할 | 손상 | ERROR
----------------------------------------------------------------
  1 | 7Zip.zip                  |   N    |  N   |  N   |   N
  2 | 7ZipBigEncrySplit.zip.001 |   Y    |  Y   |  -   |   N
  3 | 7ZipEncryption.zip        |   Y    |  N   |  -   |   N
================================================================
 총 3개 | OK: 1 | PASS: 2 | CORRUPTED: 0 | ERROR: 0
================================================================
```

- 암호화/분할/손상: `Y`=해당, `N`=해당 없음, `-`=검사 안 함
- `ERROR`: 파싱 실패, 지원하지 않는 형식 등 처리 불가
- `OK`: 손상=N, ERROR=N
- `PASS`: 암호화=Y, 손상=-, ERROR=N (CRC 미검증)
- `CORRUPTED`: 손상=Y, ERROR=N

> 아래 필드 설명은 ZIP 기준 예시이며, 확장자에 따라 출력 필드가 다를 수 있습니다.

**로컬 파일 헤더**

| 필드 | 설명 |
|------|------|
| `signature` | ZIP 로컬 파일 헤더 시그니처 (항상 0x04034B50) |
| `version` | 압축 파일 추출에 필요한 최소 ZIP 스펙 버전 |
| `generalPurposeBitFlag` | General Purpose Bit Flag (암호화/Data Descriptor 등 비트 플래그) |
| `compressionMethod` | 압축 방식 코드 (0=Stored, 8=Deflate, 99=WinZip AES) |
| `lastModifiedTime` | 최종 수정 시간 (MS-DOS 형식) |
| `headerCrc32` | ZIP 헤더의 CRC-32 체크섬 |
| `compressedSize` | 압축된 데이터 크기 (bytes) |
| `uncompressedSize` | 압축 해제 후 데이터 크기 (bytes) |
| `fileNameLength` | 파일명 길이 (bytes) |
| `extraFieldLength` | Extra Field 길이 (bytes) |
| `entryName` | 로컬 파일 헤더에 기록된 ZIP 내부 엔트리명 |
| `extraField` | Extra Field raw값 (hex, ZIP64 크기 등 추가 메타데이터 포함) |

**검증 결과**

| 필드 | 설명 |
|------|------|
| `calculatedCrc32` | 실제 계산된 CRC-32 체크섬 (계산 불가 시 null) |
| `zip64` | ZIP64 형식 여부 (true/false) |
| `hasDataDescriptor` | Data Descriptor 사용 여부 (true/false) |
| `encrypted` | 암호화 여부 (true/false) |
| `encryptionType` | 암호화 방식 (암호화 없으면 null) |
| `split` | 분할 파일 여부 (true/false) |
| `splitType` | 분할 파일 형식 (분할 아니면 null) |
| `localSizeMismatch` | 로컬 헤더 크기 불일치 여부 (Alzip 등 비표준 툴이 잘못된 compressedSize를 기록한 경우 true — 헤더 원본값 그대로 출력, CRC 검증 스킵) |
| `crcSkipped` | CRC 검증 스킵 여부 (암호화 파일로 비밀번호 없거나, 로컬 헤더 크기 불일치로 CRC 계산 불가 시 true) |
| `corrupted` | 파일 손상 여부 (true=손상됨, false=정상, null=미검증) |

## Exit Code

| Exit Code | 의미 |
|-----------|------|
| 0 | 정상 — 설정된 검증 모두 통과 |
| 1 | 오류 — 파일 없음, 파싱 실패, checker 의존성 위반 등 |
| 2 | 손상 — CRC 불일치 |
| 3 | 통과 — 암호화 파일 포함, CRC 미검증 |

## 지원 형식

### 분할 형식
- **Zip**: `archive.z01`, `archive.z02`, ..., `archive.zip`
- **7-Zip**: `archive.zip.001`, `archive.zip.002`, ..., `archive.zip.00N`

> 7-Zip 분할 파일은 반드시 첫 번째 파트(`.zip.001`)를 지정해야 합니다. `.zip.002` 이상을 단독으로 지정하면 Error로 처리됩니다.

### 암호화
- ZipCrypto (Traditional PKWARE Encryption)
- WinZip AES-128/192/256
- Strong Encryption (Certificate-based)

### 특수 케이스
- Data Descriptor 파일 (Windows 기본 압축)
- ZIP64 (4GB 이상 대용량 파일)

---

## 개발자 참고

---

## 프로젝트 구조

```
FileValidator/
├── src/main/java/com/mesim/filevalidator/
│   ├── api/
│   │   └── PasswordProvider.java         # 파일별 비밀번호 공급 함수형 인터페이스 (라이브러리 모드용)
│   ├── config/
│   │   └── AppConfig.java                # 설정 상수 모음 (프로퍼티 키/지원 값)
│   ├── validator/
│   │   ├── ValidatorApp.java              # CLI 진입점 (main)
│   │   ├── ValidatorHandler.java          # 형식별 핸들러 인터페이스 (supports/collectGroups/validate/validateSplit)
│   │   ├── ValidatorHandlerRegistry.java  # 핸들러 등록/조회 레지스트리
│   │   ├── ZipValidatorHandler.java       # ZIP 검증 핸들러 구현체 (그룹핑/검증 담당)
│   │   └── ValidationStatus.java         # 검증 결과 상태 코드 (VALID/ERROR/CORRUPTED)
│   ├── parser/
│   │   ├── Parser.java                   # 파서 인터페이스
│   │   ├── ZipParser.java                # ZIP 파일 파싱
│   │   └── ZipParserUtils.java           # 파싱 유틸리티
│   ├── checker/
│   │   ├── Checker.java                  # 체커 인터페이스
│   │   ├── ZipEncryptionChecker.java     # 암호화 탐지
│   │   ├── ZipSplitChecker.java          # 분할 파일 탐지
│   │   └── ZipCrcChecker.java            # CRC 무결성 검증
│   ├── model/
│   │   ├── ValidationResult.java         # 검증 결과 공통 인터페이스
│   │   ├── ValidationTableRow.java       # 최종 결과 테이블 행 DTO
│   │   └── ZipValidationResult.java      # ZIP 검증 결과 DTO
│   ├── exception/
│   │   └── WrongPasswordException.java   # 비밀번호 오류 예외 (라이브러리 모드용)
│   ├── logging/
│   │   └── ThreadBufferingAppender.java  # 스레드별 로그 버퍼링 Appender (병렬 처리 시 로그 블록 단위 출력)
│   └── Main.java                         # 개발용 수동 실행 진입점
├── validate.sh                           # 실행 스크립트 (로그 자동 저장)
├── validate.log                          # 검증 결과 로그 (자동 생성)
├── archive/                              # ERROR/CORRUPTED 파일 개별 로그 (자동 생성)
├── config.properties                     # 설정 파일
├── pom.xml                               # Maven 빌드 설정
└── README.md                             # 문서 (이 파일)
```

## 확장성

이 프로젝트는 향후 다른 압축 형식 지원을 고려하여 설계되었습니다:

- `api/` 패키지: 라이브러리 모드용 공개 인터페이스 (`PasswordProvider`)
- `parser/` 패키지: 파일 형식별 파서 (현재: ZIP)
- `checker/` 패키지: 검증 로직 (암호화, 분할, 손상 확인)
- `validator/` 패키지: 검증 핸들러 인터페이스/구현체, 레지스트리, CLI 진입점
- `logging/` 패키지: 멀티스레드 로그 순서 보장 (`ThreadBufferingAppender`)

향후 RAR, 7Z, TAR 등의 형식 추가 가능

## 의존성

- **Log4j 2.19.0**: 로깅
- **Zip4j 2.11.5**: 암호화된 ZIP 파일 처리
- **JUnit 5.9.3**: 테스트 (개발용)
