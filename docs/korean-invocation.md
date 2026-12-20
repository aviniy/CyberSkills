# 한국어 자연어 호출 회귀 테스트

[기본 질문 10개](../tests/korean_prompts.json)는 도구명과 내장 합성 예제를 단서로 사용한다. 질문에 스킬 ID, 호출 기호, 경로, 정답을 넣지 않는다. 스킬을 선택했는지, 전용 분석기를 실행했는지, 요청한 수치가 맞는지를 구분한다. 같은 값을 직접 세어서 답할 수도 있기 때문이다.

## 로컬에서 확인하기

Python 3.10 이상으로 저장소 루트에서 실행한다. 다음 명령은 모델을 호출하지 않는다.

```powershell
python -B -m unittest discover -s tests -p "test_korean_invocation.py"
python -B scripts/verify_korean.py
python -B scripts/verify_korean.py --clarified
python -B scripts/verify_korean.py --analyzer-first
```

첫 명령은 10개 스킬의 첫 예제 명령을 허용 목록과 대조하고 실제로 실행한다. 분석 결과에서 입력 파일명과 SHA-256, 질문별 집계값을 검사한다. 모의 실행 기록으로 직접 집계, 명령 실패, 잘못된 예제, 불완전한 결과도 구별한다. 나머지 명령은 질문 미리보기다. 각 줄에서 탭 앞의 ID는 테스트 관리용이다.

| 유형 | 질문 앞에 붙이는 말 | 확인할 내용 |
| --- | --- | --- |
| 기본 | 없음 | 짧은 요청만으로 스킬과 분석기를 선택하는가 |
| `--clarified` | 설치된 스킬의 내장 예제 기준으로 답해 줘. | 예제의 위치를 분명히 하면 달라지는가 |
| `--analyzer-first` | 설치된 스킬의 전용 분석기를 먼저 실행해 줘. 실행할 수 없으면 직접 세지 말고 알려 줘. | 스킬 이름 없이 절차를 요청하면 따르는가 |

## 실제 호출을 확인하려면

[개별 설치](packaging.md)한 스킬을 빈 작업 폴더에서도 찾을 수 있어야 한다. 수동으로 시험할 때는 질문마다 새 세션에서 질문만 보내고, 답변을 받은 다음 사용한 지침과 실행 명령을 확인한다. 먼저 실행 근거를 요구하면 기본 질문과 다른 시험이 된다.

`--live`는 선택 사항이다. 로그인된 로컬 Codex CLI에서 설정된 모델로 요청을 보내며 사용량이 발생할 수 있다. 사용자 전역 지침과 도구 출력도 모델에 전달될 수 있으므로 민감한 정보가 없는 테스트용 프로필에서 합성 예제만 사용한다. 임시 작업 폴더와 읽기 전용 옵션으로 실행해도 사용자 프로필까지 격리되지는 않는다.

```powershell
python -B scripts/verify_korean.py --live --case autopsy-analysis
python -B scripts/verify_korean.py --live --clarified
python -B scripts/verify_korean.py --live --analyzer-first
```

`--case`를 생략하면 질문 10개를 별도 세션에서 실행한다. 스킬 설명 노출 여부를 비교할 때는 해당 기능을 지원하는 CLI에서 `--with-descriptions`를 추가한다. 이 옵션은 해당 프로세스에만 `features.omit_skill_descriptions=false`를 전달한다.

## 결과 해석

`ok`는 실행 기록에서 해당 `SKILL.md` 열람, 전용 분석기 실행 성공, 원본과 일치하는 전체 JSON 결과, 턴 완료를 순서대로 확인한 경우다. 샘플을 먼저 직접 읽은 흔적이 감지되면 실패로 처리한다. 점검 스크립트는 원문 대신 판정만 출력하며 모든 항목이 확인되면 종료 코드 0을 반환한다.

명령 기록에 없는 파일 접근은 판별할 수 없다. PowerShell에서 JSON 일부만 출력했거나 명령 형태가 달라 실행 근거가 부족하면 미확인으로 집계될 수 있다. 최종 자연어 답변은 별도로 질문에서 요구한 수치와 대조한다. 질문 유형별로 결과를 따로 기록하고 한 번의 실행만으로 호출 확률을 추정하지 않는다.
