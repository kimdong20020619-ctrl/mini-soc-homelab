# pcap 분석 실행 계획 — MTA 2026-02-28 "Easy As 123"

보고서: `../../../pcap-analysis/2026-02-28-easy-as-123.md`
분석 VM: `pcap-lab` (target-web `before-wazuh-agent` 스냅샷 연결 복제, RAM 2GB, Guest Additions 없음 → 명령은 VM 콘솔에 직접 입력)
스냅샷: `clean-before-download` — 분석이 끝나면 여기로 복원

## 안전 규칙 (로드맵 5절)
- 문서 안 IOC는 디팽: 명령의 `$C2` = 45.131.214[.]85 (실행 전 `C2=` 로 지정), wget 주소는 실행 시 `hxxps`→`https`, `[.]`→`.`
- 모든 tshark 명령에 `-n`(이름 해석 끔). 빠뜨리면 악성 도메인 DNS 조회가 나갈 수 있다(NIC 제거 후엔 실패하지만 습관으로 붙인다)
- `--export-objects`, 파일 추출, 패킷 재전송 금지. IOC 주소 접속 금지
- 압축 해제는 NIC 제거 **후** VM 안에서만
- 시각은 UTC로: 명령 앞에 `TZ=UTC`

## 증거 남기는 방법
클립보드가 꺼져 있어 출력을 복사할 수 없다. 두 가지를 같이 쓴다.
1. 출력을 파일로 남긴다: 명령 끝에 `| tee ~/mta/out/<절>-<이름>.txt`
2. VirtualBox 창에서 **오른쪽 Ctrl + E**(보기 → 스크린샷 찍기) → 호스트에 PNG 저장 → `screenshots/pcap-*.png`로 옮긴다.
   스크린샷에는 디팽 안 된 IP·도메인이 보이므로, 커밋 전에 공개해도 되는지 확인한다(MTA는 공개 연습문제라 IP 자체는 공개 정보).

## 0단계 — 다운로드 (네트워크 연결 상태)
```bash
ping -c 2 deb.debian.org
sudo apt update && sudo apt install -y tshark p7zip-full
mkdir -p ~/mta/2026-02-28 ~/mta/out && cd ~/mta/2026-02-28
wget hxxps://www.malware-traffic-analysis[.]net/2026/02/28/2026-02-28-traffic-analysis-exercise.pcap.zip
stat -c %s *.zip          # 5167384
sha256sum *.zip
tshark --version | head -1
sudo poweroff
```
→ 호스트에서 NIC 제거(`VBoxManage modifyvm pcap-lab --nic1 none`) 후 다시 시작

## 1단계 — 압축 해제 (네트워크 없음)
```bash
cd ~/mta/2026-02-28
ip -br link               # lo 만 있어야 함 → 화면 캡처(보고서 2절 증거)
7z x *.zip                # 비밀번호: 사이트 about 페이지
ls -l
P=2026-02-28-traffic-analysis-exercise.pcap
sha256sum $P | tee ~/mta/out/01-pcap-sha256.txt
```

## 2단계 — 트래픽 개요 (보고서 3절)
```bash
capinfos $P | tee ~/mta/out/03-capinfos.txt
tshark -n -r $P -q -z io,phs | tee ~/mta/out/03-phs.txt
tshark -n -r $P -q -z conv,ip | head -25 | tee ~/mta/out/03-conv.txt
```
볼 것: 패킷 수, 시작·끝 시각, 내부 호스트가 몇 대인지, 경보 IP가 대화 목록에 있는지

## 3단계 — 경보 IP와 통신한 내부 호스트 (보고서 3·4.1절)
```bash
TZ=UTC tshark -n -r $P -Y "ip.addr==$C2" -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e tcp.dstport | head -20 | tee ~/mta/out/04-alert-ip.txt
```

## 4단계 — 감염 호스트 식별 (보고서 4절)
IP를 찾았으면 `V=<내부 IP>`로 둔다.
```bash
# 4.1 MAC (DHCP 또는 해당 IP의 이더넷 주소)
tshark -n -r $P -Y "dhcp" -T fields -e eth.src -e ip.src -e dhcp.option.hostname -e dhcp.option.requested_ip_address | sort -u | tee ~/mta/out/04-dhcp.txt
tshark -n -r $P -Y "ip.src==$V" -T fields -e eth.src | sort | uniq -c | tee ~/mta/out/04-mac.txt

# 4.2 호스트명 (DHCP 결과 + NBNS)
tshark -n -r $P -Y "nbns" -T fields -e ip.src -e nbns.name | sort -u | tee ~/mta/out/04-nbns.txt

# 4.3 계정명 (Kerberos — 끝이 $ 인 것은 컴퓨터 계정이라 제외)
tshark -n -r $P -Y "kerberos.CNameString" -T fields -e ip.src -e ip.dst -e kerberos.CNameString -e kerberos.realm | sort -u | tee ~/mta/out/04-kerberos.txt

# 4.3 사용자 이름(full name) — LDAP 응답에서 찾는다
tshark -n -r $P -Y 'ldap.AttributeDescription=="givenName"' -O ldap | grep -iE -A1 'givenName|displayName' | head -40 | tee ~/mta/out/04-ldap.txt
```
- LDAP에서 안 나오면 필터를 `ldap`으로 넓혀 프레임 번호부터 찾는다(필드명은 tshark 버전에 따라 다를 수 있음, 미검증)
- **실행 결과(12-12):** 이 pcap은 LDAP 내용이 보이지 않아 실패. `strings -el`(UTF-16)로 이름 후보를 찾고 → `frame contains <UTF-16LE 바이트>`로 프레임 특정 → SAMR QueryUserInfo response(프레임 339)에서 Full Name 확인
- **콘솔 입력 메모:** 클립보드가 꺼져 있어 붙여넣기 불가. AI가 `VBoxManage keyboardputstring`으로 대신 입력할 때 큰따옴표가 빠짐 → 공백은 `\ `로 이스케이프하거나 작은따옴표 사용, Enter 전에 화면 캡처로 확인

## 5단계 — NetSupport RAT C2 (보고서 5절)
```bash
# 연결 시작(SYN) 시각과 횟수
TZ=UTC tshark -n -r $P -Y "ip.addr==$C2 && tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e frame.time -e tcp.srcport | tee ~/mta/out/05-c2-syn.txt | head; wc -l ~/mta/out/05-c2-syn.txt

# 443 포트지만 TLS인지 다른 프로토콜인지 확인
tshark -n -r $P -Y "ip.addr==$C2" -q -z io,phs | tee ~/mta/out/05-c2-phs.txt

# HTTP로 해석되면 요청 내용
TZ=UTC tshark -n -r $P -Y "ip.addr==$C2 && http.request" -T fields -e frame.time -e http.request.method -e http.host -e http.user_agent -e http.request.uri | head -10 | tee ~/mta/out/05-c2-http.txt
```

## 6단계 — 감염 경로 (보고서 5절 추가 소절, 보이면)
경보 시각(19:55 UTC) 전후에 감염 호스트가 접속한 웹 주소:
```bash
TZ=UTC tshark -n -r $P -Y "ip.src==$V && (http.request || tls.handshake.type==1)" -T fields -e frame.time -e ip.dst -e http.host -e tls.handshake.extensions_server_name -e http.request.uri | tee ~/mta/out/06-web.txt | less
```
볼 것: 19:55 직전의 낯선 도메인, 스크립트·실행파일·zip을 받는 요청

## 7단계 — 마무리
1. `~/mta/out/*.txt` 내용을 보고서 각 절로 옮기기(IOC는 디팽)
2. 답안 페이지(page2.html)는 보고서 0~8절을 다 쓴 **뒤에** 열어 대조 → 차이는 10절 배운 점에
3. VM 종료 → `VBoxManage snapshot pcap-lab restore clean-before-download` (12-12 완료. 복원하면 NIC가 NAT로 돌아오므로 다음 분석 전 `--nic1 none` 다시 적용)
