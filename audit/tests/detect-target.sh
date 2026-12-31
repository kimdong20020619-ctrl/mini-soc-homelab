#!/usr/bin/env bash
# Task 9 재현(target-web, root): 웹셸 FIM(100130) + 방화벽 차단(100110). 조치 후 탐지가 유지되는지 본다.
set -u
echo "DETECT 시작 $(date -u +%FT%TZ)"
echo "DETECT | 100110 | curl example.com:8080 → $(curl -s -m 5 -o /dev/null -w '%{http_code}' http://example.com:8080 || echo "rc=$?")"
bash "/home/${SUDO_USER:-$(id -un)}"/fim_test2.sh 2>&1 | sed 's/^/DETECT | 100130 | /'
echo "DETECT | 정리 확인 | $(ls /var/www/html | tr '\n' ' ')"
echo "DETECT 끝 $(date -u +%FT%TZ)"
echo "SUMMARY | 탐지 재현 완료"
