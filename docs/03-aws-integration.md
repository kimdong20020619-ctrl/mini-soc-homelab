# AWS 로그 연계 (CloudTrail · GuardDuty → Wazuh)

홈랩 Wazuh에 **AWS 감사로그(CloudTrail)와 위협탐지(GuardDuty)**를 수집해
"클라우드 + 온프렘 통합 SOC"로 격상시킨다. (AWS 방향 전환에 맞춘 확장)

> AWS Free Tier로 실습 가능. 실제 키·버킷은 커밋 금지(.gitignore).

## 0. 사전 준비 (AWS 콘솔)
1. **CloudTrail** 활성화 → 로그를 S3 버킷에 저장 (예: `my-cloudtrail-logs`)
2. **GuardDuty** 활성화 → findings를 S3로 내보내기(Export) 설정
3. **IAM 사용자/역할** 생성 → 위 S3 버킷 **읽기 권한**(`s3:GetObject`, `s3:ListBucket`)만 부여(최소권한)
   - 액세스 키 발급(또는 EC2면 IAM Role 사용 권장)

## 1. Wazuh 서버에 AWS 자격증명 등록
```bash
# Wazuh 서버(또는 AWS wodle 실행 호스트)
sudo -u root aws configure   # 또는 ~/.aws/credentials 에 프로파일 작성
# boto3 필요 시:
sudo /var/ossec/framework/python/bin/pip3 install boto3
```

## 2. ossec.conf에 aws-s3 wodle 추가
`/var/ossec/etc/ossec.conf` (검증된 설정 형식):
```xml
<wodle name="aws-s3">
  <disabled>no</disabled>
  <interval>10m</interval>
  <run_on_start>yes</run_on_start>
  <skip_on_error>yes</skip_on_error>

  <bucket type="cloudtrail">
    <name>my-cloudtrail-logs</name>
    <aws_profile>default</aws_profile>
  </bucket>

  <bucket type="guardduty">
    <name>my-guardduty-findings</name>
    <aws_profile>default</aws_profile>
  </bucket>
</wodle>
```
반영:
```bash
sudo systemctl restart wazuh-manager
```
> 지원 타입: cloudtrail·guardduty·vpcflow·config·waf 등. 인증은 액세스키/프로파일/IAM Role ARN.

## 3. 탐지 시나리오 (AWS)
| 시나리오 | 발생시키는 법 | 기대 탐지 |
|---------|-------------|----------|
| **루트 계정 로그인** | 루트로 콘솔 로그인 | CloudTrail `ConsoleLogin`(root) 알림 |
| **S3 버킷 공개 전환** | 버킷 정책을 public으로 변경 | CloudTrail `PutBucketPolicy`/`PutBucketAcl` |
| **IAM 정책 변경** | 새 관리자 정책 부여 | CloudTrail `AttachUserPolicy` |
| **GuardDuty finding** | 테스트 findings 생성(`create-sample-findings`) | GuardDuty 위협 알림 |

GuardDuty 샘플 생성(테스트용):
```bash
aws guardduty create-sample-findings --detector-id <ID>
```

## 4. 대시보드 확인 → 문서화
- Wazuh **Threat Hunting**에서 `aws.*` 필드 알림 확인 → 스크린샷 → `detections/`에 기입
- `mitre-mapping.md`에 클라우드 기법(예: T1078 Valid Accounts, T1530 Data from Cloud Storage) 추가

## 보안 주의
- IAM은 **읽기 최소권한**만. 루트키 사용 금지.
- `~/.aws/credentials`·키는 커밋 금지.
- 실습 후 CloudTrail/GuardDuty 과금 확인(대부분 Free Tier 범위).

## 참고
- [Wazuh AWS wodle(aws-s3)](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/wodle-s3.html)
- [Wazuh AWS CloudTrail](https://documentation.wazuh.com/current/cloud-security/amazon/services/supported-services/cloudtrail.html)
