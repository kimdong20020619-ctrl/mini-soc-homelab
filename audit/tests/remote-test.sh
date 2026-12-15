#!/usr/bin/env bash
# 노트북(Git Bash)에서 실행: 스크립트와 테스트를 target-web 임시 디렉터리로 보내 테스트하고 지운다(일반 계정, sudo 없음).
set -u
cd "$(dirname "$0")/.."
tar -cf - kisa-u-audit.sh harden.sh tests/run-tests.sh tests/harden-tests.sh | ssh -i "$HOME/.ssh/homelab_ed25519" -o BatchMode=yes dongwoo@10.10.10.20 \
  'd=$(mktemp -d) && tar -C "$d" -xf - 2>/dev/null && bash "$d/tests/run-tests.sh" "$d/kisa-u-audit.sh"; r1=$?; bash "$d/tests/harden-tests.sh" "$d/harden.sh"; r2=$?; rm -rf "$d"; exit $(( r1 || r2 ))'
