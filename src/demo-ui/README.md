# 마스킹 과정 데모 UI

예시 버튼으로 시작하거나 **직접 입력** 버튼을 눌러 원하는 텍스트를 넣을 수 있어요. 원문을 넣으면 LLM으로 나가는 텍스트가 `[PASSWORD_1]` 같은 placeholder로 가려져 나오고, placeholder를 누르면 그 값이 어떤 길로 처리됐는지 순서도로 보여줘요. 발표·시연용이에요.

`server.py`는 이 저장소의 **실제 탐지기(pgdetector)** 를 `src/detector/detector.json` 설정 그대로 불러와 검사해요. 순서도의 모든 칸이 실제 결과예요.

## 실행

데모는 기본으로 **ML 기반 detector `ml_span-mmbert-base`**(`models/span-creddata-np-mmbert-base`)와 **Verifier `mmbert-small`**(`models/verifier-creddata-np-mmbert-small`)을 켜고, `candidate_policy=verifier`로 돌아요. 강한 후보는 바로 가리고, 애매한 후보만 Verifier가 다시 판정해요.

1. 이 저장소에서 `install.sh` / `install.cmd`로 설치를 마쳐요(CredSweeper 등이 `.venv`에 설치돼요).
2. 모델 저장소를 이 저장소 **옆 폴더**에 받고, 두 모델 파일을 내려받아요. git-lfs가 없어도 `curl`로 받을 수 있어요.

   ```bash
   cd ..   # 이 저장소의 부모 폴더
   git clone https://github.com/capstone-privai/promptguard-model.git
   U=https://media.githubusercontent.com/media/capstone-privai/promptguard-model/main/models
   for m in span-creddata-np-mmbert-base verifier-creddata-np-mmbert-small; do
     for f in model.safetensors tokenizer.json; do curl -L --fail -o promptguard-model/models/$m/$f $U/$m/$f; done
   done
   ```

3. ML·Verifier 패키지를 설치해요: `.venv/bin/pip install torch "transformers>=4.51,<5" numpy scikit-learn pyyaml psutil` (Verifier는 scikit-learn도 필요해요)
4. 저장소 루트에서 실행해요.

   ```bash
   ./start-demo-ui.sh                 # macOS / Linux
   start-demo-ui.cmd                  # Windows
   ./start-demo-ui.sh --rules-only    # 모델 없이 규칙 모듈만 (detector.json 기본값)
   ```

브라우저가 `http://127.0.0.1:8787/` 로 열려요. 상단에 **실제 탐지기 연결됨 · candidate_policy=verifier · Verifier on**이 뜨면 돼요. 모델 파일이나 패키지가 없으면 서버가 시작하지 않고, 무엇을 받으면 되는지 터미널에 알려줘요.

다른 번들을 쓰려면 같은 이름의 환경 변수로 덮어써요(`PG_ML_CHECKPOINT`, `PG_VERIFIER_BUNDLE`, `PG_DETECTOR_CANDIDATE_POLICY`). Mac GPU를 쓰려면 `PG_ML_DEVICE=mps`, 느려서 시간 초과가 나면 `PG_ML_TIMEOUT_SECONDS=10`을 앞에 붙여요.

`index.html`을 파일로 바로 열면 서버 없이 **시뮬레이션 모드**(브라우저용 정규식과 흉내 낸 점수)로 동작해요. 상단 표시로 구분돼요.

## 순서도에 나오는 것

placeholder를 누르면 "원래 내용" 칸부터 시작해 그 값이 지나간 칸과 선을 한 단계씩(약 0.9초 간격) 보여주고, 위쪽에 지금 단계를 한 줄로 설명해요. 모델 서버까지 가면 지나가지 않은 길(점선), 요약, 돌아올 때, 바뀐 줄을 한꺼번에 보여줘요. **▶ 과정 다시 보기**로 다시 재생할 수 있고, 시스템에서 '동작 줄이기'를 켜 두면 바로 전체를 보여줘요.

| 칸 | 실제 데이터 |
| --- | --- |
| 규칙 기반 / ML 기반 detector | 규칙 어댑터 하나당 한 칸, ML은 `ml_span-mmbert-base` 한 칸(ml-v9·ml-qwen은 표시하지 않음). 동작 중이면 이 구간에서 찾은 규칙(`rule_id`), 못 찾았으면 안 걸림, 설치가 안 됐으면 건너뜀, 꺼져 있으면 꺼짐 |
| 필터 제외 | 어댑터가 찾았지만 `Filters.reason()`이 지운 값(HTML·CSS·템플릿·코드 조각, 더미 값) |
| 후보 거르기 | 걸린 모듈을 합집합으로 모은 뒤 후보의 `strength`로 나눠요 |
| 강한 후보 / 애매한 후보 | `strength=strong`은 강한 후보로 바로 가림, `ambiguous`는 애매한 후보로 Verifier에 감 (`union` 정책이면 모두 바로 가림) |
| Verifier (mmbert-small) | 애매한 후보의 `verifier_score`와 번들 기준값. 기준 이상이면 가림, 미만이면 원문 유지 |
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
