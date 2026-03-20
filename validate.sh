#!/bin/bash

# FileValidator - 파일 검증 스크립트
#
# Usage: ./validate.sh <path1> [path2] ...
#
# Exit Codes:
#   0 - 정상 (설정된 검증 모두 통과)
#   1 - 오류 (파일 없음, 파싱 실패, checker 의존성 위반 등)
#   2 - 손상 (CRC 불일치)
#   3 - 통과 (암호화 파일 포함, CRC 미검증)
#
# 실행 결과는 validate.log 파일에 추가 기록됩니다.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
JAR_FILE="$SCRIPT_DIR/lib/file-validator-1.0-SNAPSHOT.jar"
CONFIG_FILE="$SCRIPT_DIR/config.properties"
LOG_FILE="$SCRIPT_DIR/validate.log"
ARCHIVE_DIR="$SCRIPT_DIR/archive"

# JAR 파일 존재 확인
if [ ! -f "$JAR_FILE" ]; then
    echo "ERROR: JAR file not found: $JAR_FILE"
    echo "Please run: mvn clean package"
    exit 1
fi

# 인자 확인
if [ $# -eq 0 ]; then
    echo "Usage: $0 <path1> [path2] ..."
    exit 1
fi

# 로그 헤더 (실행 시작 시간)
START_TIME=$(date '+%Y-%m-%d %H:%M:%S')
echo "" >> "$LOG_FILE"
echo "========================================" >> "$LOG_FILE"
echo "Validation started at: $START_TIME" >> "$LOG_FILE"
for arg in "$@"; do
    echo "Target: $arg" >> "$LOG_FILE"
done
echo "========================================" >> "$LOG_FILE"

# Java 실행
# stdout (파싱/체커 로그, JSON 결과, 결과 테이블) → 로그 파일에만 기록
# stderr ([N] [OK/PASS/ERROR/CORRUPTED] 진행 상황, 완료) → 터미널에 실시간 출력
java -Dconfig.file="$CONFIG_FILE" -Darchive.dir="$ARCHIVE_DIR" -jar "$JAR_FILE" "$@" >> "$LOG_FILE"

# Exit code 저장
EXIT_CODE=$?



exit $EXIT_CODE
