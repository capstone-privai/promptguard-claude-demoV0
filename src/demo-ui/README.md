# 마스킹 과정 데모 UI

예시 버튼으로 시작하거나 **직접 입력** 버튼을 눌러 원하는 텍스트를 넣을 수 있어요. 원문을 넣으면 LLM으로 나가는 텍스트가 `[PASSWORD_1]` 같은 placeholder로 가려져 나오고, placeholder를 누르면 그 값이 어떤 길로 처리됐는지 순서도로 보여줘요. 발표·시연용이에요.

`server.py`는 이 저장소의 **실제 탐지기(pgdetector)** 를 `src/detector/detector.json` 설정 그대로 불러와 검사해요. 순서도의 모든 칸이 실제 결과예요.

## 실행

`install.sh` / `install.cmd`로 설치를 먼저 마치세요(CredSweeper 같은 의존성이 `.venv`에 설치돼요). 그다음 저장소 루트에서:

```bash
./start-demo-ui.sh           # macOS / Linux
start-demo-ui.cmd            # Windows
.venv/bin/python src/demo-ui/server.py --port 8787 --no-browser   # 직접 실행
```

브라우저가 `http://127.0.0.1:8787/` 로 열려요. 상단에 **실제 탐지기 연결됨**이 뜨면 연결된 거예요. gitleaks는 따로 설치돼 있으면 자동으로 켜져요.

탐지기 설정은 환경 변수로 바꿔서 띄울 수 있어요.

```bash
PG_DETECTOR_CANDIDATE_POLICY=verifier ./start-demo-ui.sh   # Verifier 경로 시연 (promptguard-model 번들 필요)
PG_DETECTOR_ENABLE=ml-span ./start-demo-ui.sh              # ML span 어댑터 켜기 (promptguard-model 필요)
PG_DETECTOR_FILTER_DUMMY=on ./start-demo-ui.sh             # 더미 값 필터 켜기
PG_DETECTOR_DISABLE=gitleaks ./start-demo-ui.sh            # 특정 어댑터 끄기
```

`index.html`을 파일로 바로 열면 서버 없이 **시뮬레이션 모드**(브라우저용 정규식과 흉내 낸 점수)로 동작해요. 상단 표시로 구분돼요.

## 순서도에 나오는 것

| 칸 | 실제 데이터 |
| --- | --- |
| 규칙 기반 / ML 기반 detector | detector.json의 어댑터 하나당 한 칸. 동작 중이면 이 구간에서 찾은 규칙(`rule_id`), 못 찾았으면 안 걸림, 설치가 안 됐으면 건너뜀, 꺼져 있으면 꺼짐 |
| 필터 제외 | 어댑터가 찾았지만 `Filters.reason()`이 지운 값(HTML·CSS·템플릿·코드 조각, 더미 값) |
| 후보 거르기 | `candidate_policy`(union / majority / verifier)와 후보의 `strength`(strong / ambiguous) |
| Verifier | `candidate_policy=verifier`일 때 애매한 후보의 `verifier_score`와 번들 임계값 |
| 내보낼 내용 | 실제 `findings`를 Native Mod의 `redactText`와 같은 규칙(위에서부터 번호, 같은 값은 같은 번호)으로 치환 |
| Final Guard | 가린 텍스트를 같은 탐지기로 다시 검사한 남은 값 개수. 탐지 오류나 남은 값이 있으면 차단 |

어댑터가 스스로 거른 값(예: `assignment_code`)은 탐지기가 개수만 알려줘서 순서도 아래에 개수로만 보여줘요. "돌아올 때"(명령 원복 → 실행 → tool_output 재탐지)는 Native Mod 동작을 설명하는 그림이고, 이 데모에서 실제로 명령을 실행하지는 않아요.

## 보안

- 서버는 `127.0.0.1`에만 열려요. 입력은 메모리에서만 쓰고 저장하거나 로그로 남기지 않아요.
- API 응답에는 원문 값 없이 위치(UTF-16 offset)만 들어가요. `value_hash`도 빼고 보내요.
- 실제 비밀값을 넣어 시연하지 마세요. 예시 버튼의 값은 모두 가짜예요.

## 파일

- `server.py`: 데모 서버. 탐지기를 불러와 `/api/status`, `/api/explain` 제공 (표준 라이브러리만 사용)
- `index.html`: 화면과 스타일
- `ui.js`: 결과를 순서도 모델로 바꾸고 그리기 (실제 / 시뮬레이션 공통)
- `core.js`: 예시 텍스트와 시뮬레이션 모드 로직
