# 마스킹 과정 데모 UI

예시 버튼으로 시작하거나 **직접 입력** 버튼을 눌러 원하는 텍스트를 넣을 수 있어요. 원문을 넣으면 LLM으로 나가는 텍스트가 `[PASSWORD_1]` 같은 placeholder로 가려져 나오고, placeholder를 누르면 그 값이 어떤 길로 처리됐는지 순서도로 보여줘요. 발표·시연용이에요.

`server.py`는 이 저장소의 **실제 탐지기(pgdetector)** 를 `src/detector/detector.json` 설정 그대로 불러와 검사해요. 순서도의 모든 칸이 실제 결과예요.

## 실행

데모는 기본으로 **ML 기반 detector `ml_span-mmbert-base`**(`models/span-traj-combined-v6-mmbert-base`)와 **Verifier `mmbert-small`**(`models/verifier-traj-combined-v6-mmbert-small`)을 켜고, `candidate_policy=verifier`로 돌아요. 강한 후보는 바로 가리고, 애매한 후보만 Verifier가 다시 판정해요. 기준값은 번들 파일에 들어 있는 값을 그대로 써요(span 0.782, Verifier 0.0529).

1. 이 저장소에서 `install.sh` / `install.cmd`로 설치를 마쳐요(CredSweeper 등이 `.venv`에 설치돼요).
2. 모델 저장소(promptguard-model, 코드)가 이 저장소 **옆 폴더**에 있어야 해요. 번들 두 개는 GitHub 모델 저장소에 없어요. **팀 드라이브 `publish-v6` 폴더에서 tar 두 개를 받아 `promptguard-model\models`에 풀어요.** 다른 곳에서 받지 않아요.

   ```
   promptguard-model/models/span-traj-combined-v6-mmbert-base/        (span_bundle.json, model.safetensors, tokenizer.json ...)
   promptguard-model/models/verifier-traj-combined-v6-mmbert-small/   (bundle.json, model.safetensors, tokenizer.json ...)
   ```

3. ML·Verifier 패키지를 설치해요(Verifier는 scikit-learn도 필요해요).

   ```
   .venv\Scripts\pip install torch "transformers>=4.51,<5" numpy scikit-learn pyyaml psutil     (Windows)
   .venv/bin/pip install torch "transformers>=4.51,<5" numpy scikit-learn pyyaml psutil         (macOS / Linux)
   ```

4. 저장소 루트에서 실행해요.

   ```
   start-demo-ui.cmd                  (Windows)
   start-demo-ui.cmd --rules-only     (Windows, 모델 없이 규칙 모듈만. detector.json 기본값)
   ./start-demo-ui.sh                 (macOS / Linux)
   ./start-demo-ui.sh --rules-only
   ```

브라우저가 `http://127.0.0.1:8787/` 로 열려요. 상단에 **실제 탐지기 연결됨 · candidate_policy=verifier · Verifier on**이 뜨면 돼요. 모델 파일이나 패키지가 없으면 서버가 시작하지 않고, 무엇이 없는지와 어디서 받는지(팀 드라이브 `publish-v6`)를 터미널에 알려줘요.

시작 스크립트는 `PG_DETECTOR_PLACEHOLDER_KEY_FILTER=on`도 켜요. 이미 가린 접속 주소(`user:[PASSWORD_1]@host:5440/orders`)에서 포트와 경로를 비밀번호로 다시 잡는 오탐을 거르는 옵션이에요(제품 기본값은 꺼짐. 이 옵션의 코드가 없는 브랜치에서는 아무 일도 하지 않아요).

세션을 띄우는 `start-demo.cmd`와 `start-demo.sh`는 `DISABLE_AUTOUPDATER=1`도 줘요. Claude Code 자동 업데이트가 고정해 둔 엔진(2.1.291)의 `claude.exe`를 다른 이름으로 바꿔 놓고 새 파일을 채우지 못해 실행 파일이 사라진 일이 있었기 때문이에요. 이미 정해 둔 값이 있으면 그대로 둬요.

시연 세션은 도구 목록을 고정해 띄워요: `--strict-mcp-config --tools "Read,Grep,Glob"`. 실제 로그인 환경에서는 Claude Code가 요청에 싣는 내장 도구 설명(`PowerShell`, `Artifact`)과 계정에 연결된 커넥터의 도구 설명에서 Final Guard가 오탐을 내 첫 요청부터 막기 때문이에요. 도구 설명은 Mod 훅이 닿지 않는 자리라 Mod가 가릴 수도 없어요. Final Guard는 그대로 모든 글을 검사하고, 시연에 쓰지 않는 도구 정의를 요청에 싣지 않을 뿐이에요. Bash는 뺐어요. 모델이 명령을 직접 짜면 그 코드와 자동 모드 분류기 요청에서도 오탐이 나기 때문이에요. 목록은 `PG_DEMO_TOOLS`로 바꿀 수 있어요.

**시연 구성: 세션은 규칙만, ML과 Verifier는 예시 화면으로.** ML+Verifier는 실제 API에서 도구 호출 ID 오탐으로 도구를 쓰는 턴이 막혀요(API가 주는 `toolu_…` ID를 ml-span이 SECRET으로 잡아요). 그래서 시연 세션은 `start-demo.cmd --rules-only --examples`(macOS/Linux는 `./start-demo.sh --rules-only --examples`)로 띄워요. 8787 화면은 세션과 연결된 규칙만 화면이고, 8788 화면은 ML+Verifier로 예시 버튼만 보여 주는 화면이에요. 8788 화면 맨 위에는 "예시 전용 · 세션과 연결 안 됨"이 나와요. 이 서버는 `--examples-only`로 떠서 세션의 토큰이 있어도 세션 연결(`/api/live/*`)이 생기지 않아요. 포트는 `PG_DEMO_EXAMPLES_PORT`로 바꿔요.

다른 번들을 쓰려면 같은 이름의 환경 변수로 덮어써요(`PG_ML_CHECKPOINT`, `PG_VERIFIER_BUNDLE`, `PG_DETECTOR_CANDIDATE_POLICY`). Mac GPU를 쓰려면 `PG_ML_DEVICE=mps`, 느려서 시간 초과가 나면 `PG_ML_TIMEOUT_SECONDS=10`을 앞에 붙여요.

예시 버튼 **문장 속 비밀번호**는 규칙 모듈이 못 잡고 ML만 잡는 글이에요(`KEY=값` 모양이 없고, 값이 문장이나 명령 안에 있어요). v6 구성에서는 값 세 개를 모두 ML이 찾아 가려요(둘은 강한 후보로 바로, 하나는 애매한 후보로 Verifier를 거쳐서). 규칙만 모드에서는 이 예시에서 0개가 잡히고 원문이 그대로 나가요. 그 차이를 보여 주는 예시예요. 시뮬레이션 모드에서도 아무것도 가려지지 않아요.

`index.html`을 파일로 바로 열면 서버 없이 **시뮬레이션 모드**(브라우저용 정규식과 흉내 낸 점수)로 동작해요. 상단 표시로 구분돼요.

## 순서도에 나오는 것

placeholder를 누르면 "원래 내용" 칸부터 시작해 그 값이 지나간 칸과 선을 한 단계씩(약 2초 간격) 보여주고, 위쪽에 지금 단계를 한 줄로 설명해요. 모델 서버까지 가면 지나가지 않은 길(점선), 요약, 돌아올 때, 바뀐 줄을 한꺼번에 보여줘요. **▶ 과정 다시 보기**로 다시 재생할 수 있고, 시스템에서 '동작 줄이기'를 켜 두면 바로 전체를 보여줘요.

| 칸 | 실제 데이터 |
| --- | --- |
| 규칙 기반 / ML 기반 detector | 규칙 어댑터 하나당 한 칸, ML은 `ml_span-mmbert-base` 한 칸(ml-v9·ml-qwen은 표시하지 않음). 동작 중이면 이 구간에서 찾은 규칙(`rule_id`), 못 찾았으면 안 걸림, 설치가 안 됐으면 건너뜀, 꺼져 있으면 꺼짐 |
| 필터 제외 | 어댑터가 찾았지만 `Filters.reason()`이 지운 값(HTML·CSS·템플릿·코드 조각, 더미 값) |
| 후보 거르기 | 걸린 모듈을 합집합으로 모은 뒤 후보의 `strength`로 나눠요 |
| 강한 후보 / 애매한 후보 | `strength=strong`은 강한 후보로 바로 가림, `ambiguous`는 애매한 후보로 Verifier에 감 (`union` 정책이면 모두 바로 가림) |
| Verifier (mmbert-small) | 애매한 후보의 `verifier_score`와 번들 기준값. 기준 이상이면 가림, 미만이면 원문 유지 |
| 내보낼 내용 | 실제 `findings`를 Native Mod의 `redactText`와 같은 규칙(위에서부터 번호, 같은 값은 같은 번호)으로 치환 |
| Final Guard · 이 글만 다시 검사한 결과 | 가린 텍스트를 같은 탐지기로 다시 검사한 남은 값 개수. 탐지 오류나 남은 값이 있으면 차단. 화면이 계산한 값이에요 |
| Final Guard · 실제 판정 | 세션이 연결됐을 때만. 세션의 Final Guard가 실제 요청에 내린 판정(통과/차단, 이유, 종류와 개수)을 감사 기록 `guard-audit.jsonl`에서 읽어 보여줘요. 요청 전체에 대한 판정이라 위 칸과 다를 수 있어요 |

어댑터가 스스로 거른 값(예: `assignment_code`)은 탐지기가 개수만 알려줘서 순서도 아래에 개수로만 보여줘요. "돌아올 때"(명령 원복 → 실행 → tool_output 재탐지)는 Native Mod 동작을 설명하는 그림이고, 이 데모에서 실제로 명령을 실행하지는 않아요.

## 세션 연결 (시연 전용)

`promptguard run`으로 띄운 Claude Code 세션에서 프롬프트를 보내거나 도구가 실행되면, 가리기 전 원문이 이 화면에 자동으로 뜨고 바로 검사돼요. 발표자는 화면에서 placeholder만 누르면 돼요.

> **합성 프로젝트(`sample-protected-project`)에서만 쓰세요.** 가리기 전 원문을 화면에 띄우는 기능이에요. 실제 프로젝트나 실제 비밀값이 있는 폴더에서는 쓰지 마세요. 기본은 꺼져 있고, 아래 시연 실행 스크립트로 띄울 때만 켜져요.

```bash
./start-demo.sh                 # macOS / Linux
start-demo.cmd                  # Windows
./start-demo.sh --rules-only    # 모델 없이 규칙 모듈만 (서버와 세션 둘 다)
```

스크립트는 (1) 데모 서버를 새 창에서 띄우고, (2) 같은 탐지기 설정과 훅을 붙여 `sample-protected-project`에서 `promptguard run`을 실행해요. 탐지기 설정(`PG_DETECTOR_ENABLE`, `PG_ML_CHECKPOINT`, `PG_DETECTOR_CANDIDATE_POLICY`, `PG_VERIFIER_BUNDLE`, `PG_GITLEAKS_BIN`)과 포트(`PG_DEMO_PORT`, 기본 8787)는 스크립트 위쪽 "설정" 칸 한곳에 있고, 같은 이름의 환경 변수를 미리 주면 그 값이 우선이에요. 런처가 검증한 Claude Code 버전(2.1.291)이 PATH에 없으면 `PG_CLAUDE_BINARY`로 알려 주세요.

화면 위쪽 **세션** 칸:

- **세션 연결됨 / 대기 중**: 세션이 떠 있는지 보여줘요.
- **이벤트 목록**: 최근 것이 위예요. `Read(.env)` 같은 제목, 글자 수, 가린 개수, 화면에 뜨기까지와 검사가 끝나기까지 걸린 시간이 나와요. 누르면 그 이벤트로 돌아가요.
- **최신 따라가기**: 켜져 있으면 새 이벤트가 오는 대로 원문 칸에 띄워요. 순서도를 설명하는 동안 화면이 바뀌지 않게 하려면 꺼요. 지난 이벤트를 누르면 자동으로 꺼지고, 다시 켜면 가장 최근 이벤트로 가요.
- 예시 버튼, 직접 입력, 순서도 재생은 그대로예요. 원문을 고치거나 예시를 누르면 세션 이벤트 보기에서 나와요.

placeholder 번호는 실제 세션처럼 이벤트를 넘어 이어져요(같은 값은 같은 번호). 세션이 CLAUDE.md나 대화 기록에서 가린 값도 번호를 먼저 가져가기 때문에, 화면에 띄우지 않는 그런 글도 같은 순서로 검사해서 번호만 맞춰요. 탐지기가 이번 글에서는 못 찾았지만 앞에서 가린 값이 다시 나오면 "세션 금고"가 같은 placeholder로 다시 가린 것으로 표시해요.

동작 방식, 화면과 모델이 본 placeholder를 비교한 결과, 걸린 시간, 한계는 [docs/DEMO_LIVE_SESSION.md](../../docs/DEMO_LIVE_SESSION.md)에 있어요.

## 보안

- 서버는 `127.0.0.1`에만 열려요. 입력은 메모리에서만 쓰고 저장하거나 로그로 남기지 않아요.
- API 응답에는 원문 값 없이 위치(UTF-16 offset)만 들어가요. `value_hash`도 빼고 보내요.
- 실제 비밀값을 넣어 시연하지 마세요. 예시 버튼의 값은 모두 가짜예요.
- 세션 연결은 환경 변수 `PG_DEMO_TOKEN`이 있을 때만 생겨요(`/api/live/*`). 시연 실행 스크립트가 실행할 때마다 임의 토큰을 만들어 환경 변수로만 넘겨요.
  - 받는 쪽(`POST /api/live/event`, `/api/live/hook`)은 토큰이 맞을 때만, 이 컴퓨터에서 이 서버 주소로 온 요청만 받아요. 다른 Origin이나 다른 Host 이름으로 온 요청은 거절해요.
  - 세션에서 온 원문은 메모리에 최근 50개만 두고 서버를 끄면 사라져요. 파일, 로그, 감사 기록에 쓰지 않아요. 훅(`live-hook/send.cjs`)도 127.0.0.1이나 localhost가 아니면 보내지 않고, 아무것도 파일에 쓰지 않아요.
  - 화면이 이벤트를 가져가는 `GET /api/live/events`의 응답에는 원문이 들어 있어요(화면에 띄워야 하니까요). 그래서 이 기능은 합성 프로젝트 전용이에요.

## 파일

- `live.py`: 세션 연결의 이벤트 목록과 세션 금고(번호 매기기). 메모리에만 둬요
- `live-hook/send.cjs`: 시연 세션에 붙는 훅. 도구 출력 원문과 세션 시작·종료를 데모 서버로 보내요(300ms 안에 안 되면 조용히 넘어가요)
- `live-hook/settings.cjs`: 그 훅을 붙이는 Claude Code 설정 파일을 만들어요(`promptguard run -- --settings <파일>`)
- `server.py`: 데모 서버. 탐지기를 불러와 `/api/status`, `/api/explain` 제공 (표준 라이브러리만 사용)
- `index.html`: 화면과 스타일
- `ui.js`: 결과를 순서도 모델로 바꾸고 그리기 (실제 / 시뮬레이션 공통)
- `core.js`: 예시 텍스트와 시뮬레이션 모드 로직
