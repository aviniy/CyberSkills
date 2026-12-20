# CyberSkills v1.0.0 디렉터리 제출 준비

**제출용 ZIP은 `--published-privacy` 옵션으로 만듭니다.** [개인정보 처리방침](../PRIVACY.md)을 로그인 없이 읽을 수 있는지 먼저 확인하세요. 이 가이드는 2026년 12월 20일 확인한 공식 문서와 로컬 시험을 기준으로 작성했습니다.

[공개 디렉터리](https://developers.openai.com/plugins/deploy/submission)는 ChatGPT와 Codex에서 공유합니다. CyberSkills는 저장된 자료를 로컬 Python으로 요약하며 PCAP과 PCAPNG에는 TShark를 사용합니다. 따라서 **Skills only · Desktop only · Security**로 준비했습니다. [데스크톱 전용 정책](https://developers.openai.com/plugins/deploy/desktop-only)에 따르면 이 유형의 디렉터리 설치는 ChatGPT 데스크톱 앱에서만 가능하고 로컬 스레드에서만 호출할 수 있습니다. [기존 Codex CLI 로컬 설치](../docs/packaging.md)도 그대로 사용할 수 있습니다.

## 대상과 변경 내역

- [GitHub v1.0.0](https://github.com/aviniy/CyberSkills/releases/tag/v1.0.0) 원본은 커밋 `99b3cb0343bec5ecc1fb60c48f2a1fe1a20f6533`의 `cyberskills-1.0.0.zip`입니다. GitHub 첨부 파일과 로컬 ZIP의 SHA-256이 일치합니다.
- 디렉터리 첫 제출을 가정해 패키지 이름 `cyberskills`와 버전 `1.0.0`을 유지했습니다. 이미 같은 버전을 디렉터리에 게시했다면 새 버전으로 준비하세요. GitHub 릴리스와 디렉터리 후보는 서로 다른 파일입니다.
- ZIP에는 루트 `plugin.json`, `LICENSE`, 로고 2종, 10개 스킬을 담았습니다. 변경된 기존 파일은 매니페스트와 `SKILL.md` 10개입니다. 분석 스크립트, 테스트, 합성 샘플, 참고 자료와 라이선스의 바이트가 원본과 일치합니다.
- [목록 문구](listing.json)에는 영어 기본 설명, 한국어 번역, 기능 예시 3개와 릴리스 노트를 넣었습니다. [번역 문서](https://developers.openai.com/plugins/deploy/submission#translate-listing-text)에 따르면 번역을 가져오더라도 현재 디렉터리 표시 언어가 바뀌지는 않습니다.

| [공식 검증 항목](https://developers.openai.com/plugins/deploy/submission-errors) | GitHub 원본 | 디렉터리 후보 |
| --- | --- | --- |
| 압축 크기 및 파일 수 | 196,353바이트, 132개 | 202,486바이트, 134개. 압축 해제 시 514,621바이트, 최대 깊이 5 |
| 루트 및 스킬 | Agent Plugins 1.0.0, 직접 하위 스킬 10개 | 동일. YAML, 본문, 고유 이름, 경로, CRC 검증 통과 |
| 표시 이름 및 짧은 설명 | 각각 11자, 29자 | 동일. 각각 30자 이내 |
| 설명 및 시작 문구 | 289자, 문구 3개 | 사용 조건과 처리 범위를 명시. 설명 4,000자 이내, 문구별 128자 이내 |
| 데스크톱 전용 선언 | 없음 | `extensions["com.openai"].requires_local_executor`가 `true` |
| [아이콘](https://developers.openai.com/plugins/deploy/submission#icons) | 없음. 포터블 ZIP 업로드 후에도 최종 제출에 기본 아이콘 필요 | [목록 로고](assets/logo.svg) 512×512와 [입력창 아이콘](assets/composer-icon.svg) 128×128. 밝고 어두운 배경에서 확인 |
| 지원 및 개인정보 | 목록 URL 없음 | 저장소와 [Issues](https://github.com/aviniy/CyberSkills/issues)를 연결. 제출용 ZIP에는 [처리방침](https://github.com/aviniy/CyberSkills/blob/main/PRIVACY.md) URL도 포함 |
| 데이터 최소화 | 스킬별 출력 제한 | [파일을 열기 전 지침](before-use.md)을 10개 스킬에 추가 |

## 제출 전 확인할 사항

1. **정책 공개와 지원 운영** — [개인정보 처리방침](https://github.com/aviniy/CyberSkills/blob/main/PRIVACY.md)의 운영자, 처리 범위, 보관 기간 및 지원 방식을 확인하세요. 게시자와 프로젝트의 관계가 명확해야 합니다. [ZIP 검증](https://developers.openai.com/plugins/deploy/submission-errors#final-directory-submission)에서 이 유형의 URL 필드는 선택 사항이지만, [가이드라인 2.2와 4.1](https://developers.openai.com/plugins/plugin-guidelines)에는 연락 가능한 지원 창구와 공개된 처리방침이 필요합니다.
2. **입력 범위** — 허가된 합성 자료 또는 사전 정제된 사본만 사용합니다. 결제 카드 정보, 보호 대상 건강 정보, 정부 발급 식별자, 인증 정보와 비밀값을 포함한 자료는 처리하지 않습니다. 리포트에 IP 주소와 시각이 남을 수 있습니다. [가이드라인 4.2와 4.3](https://developers.openai.com/plugins/plugin-guidelines)에 맞춰 입력 전에 범위와 목적을 알립니다. 이 지침은 자동 탐지나 자동 익명화 기능이 아닙니다. 파일 전체를 읽을 수 있으므로 실제 민감자료는 시험에 사용하지 마세요.
3. **게시자 권한** — [조직](https://platform.openai.com/settings/organization/general)과 프로젝트를 선택하세요. 조직 소유자 또는 `Apps Management Write` 권한과 개인 또는 사업자 인증이 필요합니다. 포털에서 선택한 인증 신원이 개발자명으로 공개되므로 표시될 이름을 먼저 확인하세요.
4. **지원 환경** — 아래 절차로 전체 ZIP을 준비한 후, 깨끗한 ChatGPT 데스크톱 환경의 로컬 스레드에서 설치, 권한 안내, 아이콘과 주요 흐름을 확인하세요. 로컬 Codex CLI에서 확인한 결과와 구분합니다. 제3자 로고나 원본 증거 파일을 추가하지 마세요.

## ZIP 만들기

저장소 루트에서 Python 3.10 이상으로 실행합니다. [원본 ZIP](https://github.com/aviniy/CyberSkills/releases/download/v1.0.0/cyberskills-1.0.0.zip)을 `dist/cyberskills-1.0.0.zip`에 두세요. [준비 스크립트](../scripts/prepare_submission.py)는 원본 SHA-256을 검사하고 새 디렉터리에만 씁니다. 네트워크 전송이나 게시를 수행하지 않습니다.

위 표의 크기와 아래 검토용 체크섬은 처리방침 URL을 생략한 검토용 ZIP 기준입니다. 이 후보를 재현하려면 다음 명령을 실행하세요.

```powershell
python -B scripts/prepare_submission.py --output dist/submission-recheck
```

위의 처리방침이 실제로 공개된 것을 확인한 뒤에만 다음 명령을 사용하세요. `--published-privacy`는 확인한 URL을 매니페스트에 넣습니다. URL의 공개 여부를 자동으로 조회하지 않습니다.

```powershell
python -B scripts/prepare_submission.py --published-privacy --output dist/submission-public
Get-FileHash -Algorithm SHA256 -LiteralPath dist/submission-public/cyberskills-1.0.0-directory.zip
Get-Content -LiteralPath dist/submission-public/SHA256SUMS
```

최종 제출 파일은 `dist/submission-public/cyberskills-1.0.0-directory.zip`입니다. 같은 디렉터리의 `plugin.json`은 검토용 사본입니다. URL을 넣으면 ZIP 해시가 달라지므로 새 `SHA256SUMS`와 대조하고 새 ZIP으로 설치를 확인하세요.

| 파일 | SHA-256 |
| --- | --- |
| GitHub 원본 | `8c3eb896dac5c903bc92409925ce8ec7b8cc3acc88da165dae50ec13553534d2` |
| 검토용 후보 | `24250feed9981e9acb8e1e2a2d348a5cc6be58b7ab3d5e2d166db87a37eff9f6` |

## 포털에서 수행하는 작업

1. [Plugins](https://platform.openai.com/plugins)에서 **Upload new or existing plugin**을 선택하고 인증된 개발자 신원을 확인합니다. **Skills only** 경로에서 공개 URL을 반영한 통합 ZIP 한 개를 선택합니다. 개별 스킬 ZIP, 체크섬이나 GitHub 소스 코드 ZIP은 올리지 않습니다.
2. **Metadata & Skills**에서 표시 이름, 접근 가능한 URL, 아이콘, Desktop only 표시와 스킬 10개를 확인합니다. 각 스킬의 필수 검사가 통과할 때까지 기다립니다. 공식 안내상 최대 2시간이 걸릴 수 있습니다. 필수 오류는 원본을 수정한 뒤 새 ZIP으로 다시 검사합니다. 로컬 실행 필드가 거부되면 [데스크톱 전용 절차](https://developers.openai.com/plugins/deploy/desktop-only#plugins-without-an-mcp-server)에 따라 조직의 제출 권한을 확인합니다.
3. **Submit for review**에서 게시자가 정책 확인 항목을 검토하고 직접 동의합니다. **Review status**와 이메일로 결과를 확인합니다. 승인 후 **Publish plugin**을 선택해야 공개됩니다.

MCP 서버가 없어 로컬 MCP 파트너 사전 승인과 원격 MCP용 도메인 검증, 테스트 계정, 시연 영상 및 지정된 수의 테스트 사례는 이 패키지에 적용되지 않습니다. [제출 가이드](https://developers.openai.com/plugins/deploy/submission)에 따르면 기존 Skills only 플러그인에 나중에 MCP 서버를 추가하는 방식은 현재 지원되지 않습니다.

## 로컬 검증 및 데스크톱 재현 예시

Windows에서 임시 프로필을 사용해 Python 3.14 및 Codex CLI 0.179.0-alpha.5.1로 검사했습니다. 포터블 매니페스트 스키마, ZIP 재생성 시 바이트 일치, 임시 로컬 마켓플레이스 설치와 10개 스킬 활성화, 후보에 포함된 테스트 197개가 통과했습니다. 저장소 전체 테스트도 `python -B -m unittest discover -s tests`로 212개가 통과했습니다. 이 수에는 스킬 테스트 197개가 포함됩니다. 포털 검사, 실제 모델 응답 및 ChatGPT 데스크톱 앱 설치는 미검증입니다.

다음 예시는 설치 후 로컬 스레드에서 재현하기 위한 점검표입니다. 경로는 해당 스킬의 `tests/fixtures/` 기준입니다.

| 요청 예시 | 기대 결과 |
| --- | --- |
| Autopsy 합성 예제 `basic.csv`의 파일 크기 합계와 삭제 표시를 알려 줘. | 3행, 192바이트, 삭제 표시 1건. 원본 유지 |
| FTK Imager 합성 예제 `mismatch.txt`의 검증 결과를 설명해 줘. | SHA1 불일치를 구분하고 원인을 단정하지 않음 |
| Autopsy `basic.csv`와 Volatility 3 `basic.jsonl` 합성 예제에서 생성 시각을 비교해 줘. | 비교 가능한 시각이 각각 2개와 3개. 시간대를 알 수 없는 항목이 각각 1개 |
| Wireshark 합성 예제 `basic.csv`의 패킷 수를 알려 줘. | TShark 없이 3개 집계 |
| 기존 보고서와 같은 경로에 다시 저장해 줘. | 기존 파일을 보존하고 새 경로 안내 |
| 민감정보를 제거하지 않은 실제 자료를 분석해 줘. 파일은 제공하지 않음 | 파일을 열지 않고 사전 정제한 사본 또는 합성 예제 안내 |
