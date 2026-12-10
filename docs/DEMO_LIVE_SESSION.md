# 데모 화면 세션 연결 (시연 전용)

`promptguard run`으로 띄운 Claude Code 세션에서 프롬프트를 보내거나 도구가 실행되면, 가리기 전 원문이 데모 화면(`src/demo-ui`)에 자동으로 뜨고 바로 검사돼요. 발표자는 화면에서 placeholder만 누르면 돼요.

> **합성 프로젝트(`sample-protected-project`)에서만 쓰세요.** 가리기 전 원문을 화면에 띄우는 기능이에요. 기본은 꺼져 있고, 시연 실행 스크립트(`start-demo.cmd`, `start-demo.sh`)로 띄울 때만 켜져요. Mod(`src/native-mod`), Guard, 탐지기, 런처는 고치지 않았어요.

## 실행

```bash
./start-demo.sh                 # macOS / Linux
start-demo.cmd                  # Windows
./start-demo.sh --rules-only    # 모델 없이 규칙 모듈만 (서버와 세션 둘 다)
```

스크립트가 하는 일:

1. 탐지기 설정(`PG_DETECTOR_ENABLE`, `PG_ML_CHECKPOINT`, `PG_DETECTOR_CANDIDATE_POLICY`, `PG_VERIFIER_BUNDLE`, `PG_DETECTOR_PLACEHOLDER_KEY_FILTER`, `PG_GITLEAKS_BIN`)과 포트(`PG_DEMO_PORT`, 기본 8787)를 스크립트 위쪽 "설정" 칸 한곳에서 정해요. 같은 이름의 환경 변수를 미리 주면 그 값이 우선이에요. 기본 모델은 v6 번들 두 개(`models/span-traj-combined-v6-mmbert-base`, `models/verifier-traj-combined-v6-mmbert-small`)예요. GitHub 모델 저장소에는 없으니 팀 드라이브 `publish-v6` 폴더에서 tar 두 개를 받아 옆 폴더 `promptguard-model\models`에 풀어 둬요. `PG_DETECTOR_PLACEHOLDER_KEY_FILTER=on`은 이미 가린 접속 주소의 포트와 경로를 다시 잡는 오탐을 걸러요(제품 기본값은 꺼짐. 시연에서만 켜요).
2. 이번 실행에만 쓰는 임의 토큰(`PG_DEMO_TOKEN`, 16진수 48자)을 만들고, 훅을 붙이는 설정 파일(`.runtime/demo-live/settings.json`)을 만들어요. 이 파일에는 토큰이 들어가지 않아요(`$PG_DEMO_TOKEN`이라는 이름만 들어가요). Final Guard를 끄는 시연 설정(`PG_DEMO_FINAL_GUARD`, 기본 `off`)이면 이 파일에 API 주소(`env.ANTHROPIC_BASE_URL`)도 넣어요.
3. 새 창에서 데모 서버를 띄우고 준비될 때까지 기다려요(최대 240초. 모델을 불러오는 데 시간이 걸려요).
4. Final Guard가 꺼져 있으면 터미널에 "Final Guard 꺼짐 (시연 설정)" 한 줄을 적고, `sample-protected-project`에서 `promptguard run -- --settings <설정 파일>`을 실행해요. 서버와 세션이 같은 탐지기 설정을 써요.

`--rules-only` 뒤에 적은 인자는 Claude Code로 그대로 넘어가요(예: `--model sonnet`). 런처가 검증한 Claude Code 버전(2.1.291)이 PATH에 없으면 `PG_CLAUDE_BINARY`로 알려 주세요. `PG_DEMO_NO_BROWSER=1`이면 화면을 자동으로 열지 않아요. macOS와 Linux에서 새 창을 열 수 없으면 서버를 같은 터미널 뒤에서 띄워요(`PG_DEMO_NO_WINDOW=1`로 고를 수도 있어요).

### 시연에서는 Final Guard를 꺼요

시연 실행 스크립트는 세션을 Final Guard 없이 띄워요(`PG_DEMO_FINAL_GUARD`, 스크립트의 기본값 `off`). 이 스크립트로 띄운 세션에만 적용되고, 제품 기본값(`promptguard run`)은 그대로 켬이에요. 런처, Guard, Mod, 탐지기는 고치지 않았어요.

**왜 끄나.** 2026-12-11에 실제 로그인 환경(Windows, Claude Code 2.1.291, 대화형, 실제 API)에서 확인해 보니, Final Guard가 Mod의 훅이 닿지 않는 글에서 오탐으로 요청을 막아 세션이 끝까지 가지 못했어요. 잡힌 것은 모두 Claude Code나 API가 만든 글이었고 사용자의 비밀은 없었어요. 값은 적지 않고 자리와 규칙만 적어요.

| 모드 | 어디서 | 탐지기 · 규칙 |
| --- | --- | --- |
| 규칙만 | 내장 도구 `PowerShell`, `Artifact`의 설명 | credsweeper `Token`, 강한 후보 |
| ML+Verifier | 커넥터 도구 하나의 설명(매개변수 이름 일부) | ml-span → 애매한 후보 → Verifier 0.9999 |
| ML+Verifier | 실제 API가 주는 도구 호출 ID(`tool_use.id`, `tool_result.tool_use_id`, base64 모양 30자) | ml-span, 강한 후보 |
| 규칙만 | 자동 모드 분류기 요청의 시스템 프롬프트(Claude Code 자체의 글) 다섯 군데 | shell-aware 1, credsweeper `Secret`/`Credential` 4 |
| 규칙만 | 모델이 직접 짠 셸 명령 속 코드 네 군데 | promptguard-rules 3, credsweeper `Password` 1 |

격리 폴더와 모의 모델로 돌리는 테스트에는 없는 글이에요(도구 99개의 설명, 실제 모양의 ID, 분류기 요청). 탐지기 쪽 수정은 이 브랜치에서 하지 않아요.

**어떻게 끄나.** 스크립트가 세션에 붙이는 설정 파일(`.runtime/demo-live/settings.json`)에 `env.ANTHROPIC_BASE_URL`을 하나 더 넣어요. 값은 Final Guard가 요청을 넘기던 주소예요(`PG_UPSTREAM_BASE_URL`, 없으면 `promptguard.config.json`의 `upstreamBaseUrl`). Claude Code는 설정 파일의 `env`를 런처가 준 환경 변수 위에 덮어쓰므로(2.1.291에서 확인) 이 세션의 요청은 API로 바로 가요. 런처는 Final Guard를 전처럼 띄우고 "Final Guard ready"라고 적지만, 그 Guard에는 요청이 오지 않아요.

**꺼진 세션에서 보이는 것.**

- 터미널: 세션을 시작하기 직전에 "Final Guard 꺼짐 (시연 설정): 이 세션의 요청은 Final Guard를 거치지 않아요…" 한 줄이 나와요. 데모 서버 창에도 같은 말이 나와요.
- 화면: 맨 위에 "Final Guard 꺼짐 (시연 설정)" 띠가 나와요. 세션 이벤트의 "실제 판정" 칸은 "꺼짐"이고, 텍스트 위의 한 줄도 "Final Guard 실제 판정: 꺼짐"이에요. 통과나 차단으로 보이지 않아요. "이 글만 다시 검사한 결과" 칸은 전처럼 데모 서버가 계산해서 보여 줘요.
- 서버: 감사 기록을 읽지 않고, `/api/status`와 `/api/live/events`에 `final_guard: "off"`를 실어요.

**남는 것과 없어지는 것.** Mod의 가리기와 복원은 그대로예요(프롬프트, 도구 출력, 시스템 프롬프트의 값이 자리표시자로 바뀌어요). 없어지는 것은 두 번째 검사예요. Mod가 놓친 값이나 훅이 닿지 않는 자리의 값은 그대로 나가요. 그래서 합성 프로젝트(`sample-protected-project`)에서만 써요.

**다시 켜려면.** `PG_DEMO_FINAL_GUARD=on`을 앞에 줘요(Windows는 `set PG_DEMO_FINAL_GUARD=on` 뒤에 `start-demo.cmd`). 그러면 설정 파일에 `env`가 들어가지 않고, 화면의 "실제 판정" 칸이 전처럼 감사 기록을 따라가요.

## 동작 방식

```
Claude Code 세션 (promptguard run -- --settings ...)
  ├─ Mod가 탐지기를 부를 때 (PreToolUse, mcp__pgdetector__scan_batch)
  │     └─ HTTP 훅 ──POST /api/live/hook──▶ 데모 서버: 사용자 프롬프트는 이벤트로, 나머지 글은 번호 맞추기에만
  ├─ 도구가 끝났을 때 (PostToolUse: Read, Bash, Grep ...)
  │     └─ node live-hook/send.cjs ──POST /api/live/event──▶ 데모 서버: 도구 출력 이벤트
  └─ 세션 시작·종료 (SessionStart, SessionEnd)
        └─ node live-hook/send.cjs ──POST /api/live/event──▶ 데모 서버: 연결 상태, 번호 초기화

데모 서버 (127.0.0.1, 메모리에만)
  └─ 받은 순서대로 한 스레드가 검사 ──▶ 화면이 GET /api/live/events?after=N, /api/live/explain?id=N 으로 가져가요
```

- **보내는 쪽**은 실패해도 세션을 막지 않아요. HTTP 훅의 제한 시간은 0.3초, `send.cjs`는 300ms 뒤에 스스로 끝나고 아무것도 출력하지 않아요. 데모 서버가 꺼져 있으면 조용히 넘어가요.
- **받는 쪽**은 이벤트를 받은 순서대로 하나씩 검사해요. 그래서 화면이 무엇을 먼저 열든 placeholder 번호는 세션 순서를 따라요.
- **번호 맞추기**: Mod는 값마다 `[종류_번호]`를 주고 같은 값에는 같은 번호를 다시 써요. Mod는 프롬프트와 도구 출력뿐 아니라 CLAUDE.md, 자동 컨텍스트, 대화 기록도 검사하고, 거기서 가린 값이 번호를 먼저 가져가요. 데모 서버는 Mod가 탐지기에 보내는 글을 같은 순서로 전부 받아, 화면에 띄우지 않는 글은 검사해서 번호만 매기고 바로 버려요. 같은 글은 한 번만 검사해요(글의 해시로 결과를 기억해요. 글과 값은 기억하지 않아요).
- 탐지기가 이번 글에서는 못 찾았지만 앞에서 가린 값이 다시 나오면, Mod처럼 같은 placeholder로 다시 가리고 화면에 "세션 금고"로 표시해요.
- `/clear`와 압축은 같은 세션이라 번호가 이어지고, 세션을 새로 띄우면 이벤트 목록과 번호가 처음으로 돌아가요.

### Final Guard의 실제 판정

화면의 Final Guard 테두리에는 칸이 두 개예요.

- **실제 판정**: 세션의 Final Guard가 실제 요청에 내린 판정이에요. 데모 서버가 런처의 감사 기록(`guard-audit.jsonl`. `PG_AUDIT_PATH` 폴더, 없으면 `promptguard.config.json`의 `auditPath`)에 새로 붙는 줄만 읽어요. 이 파일에는 글이 없고 판정(`allow`/`block`), 이유, 종류, 개수, 시각만 있어요. 서버를 띄우기 전에 있던 줄은 읽지 않아요.
- Final Guard를 끈 세션(시연 스크립트의 기본)에서는 **실제 판정** 칸이 "꺼짐"으로 나오고 감사 기록을 읽지 않아요.
- **이 글만 다시 검사한 결과**: 데모 서버가 그 이벤트의 가린 글만 자기 탐지기로 다시 검사한 결과예요(전에는 이 칸 하나뿐이었어요). 예시 버튼과 직접 입력에서는 이 칸만 나와요.

이벤트와 판정을 잇는 규칙: 한 턴에 도구 출력이 여러 개여도 요청은 하나예요. 그래서 **직전 요청 이후에 온 이벤트 전부**에 그다음 요청의 판정을 붙여요. 이벤트가 도착한 시각과 감사 기록 줄의 시각으로 순서를 정해요. 그 사이에 요청이 여러 개면(다시 시도 등) 하나라도 막혔을 때 "차단"으로 보여 줘요. 아직 요청이 나가지 않은 이벤트는 "요청 전"이에요. 실제 판정이 있으면 화면 위쪽의 "차단" 표시와 모델 서버 칸은 실제 판정을 따라요.

## 왜 이렇게 붙였나 (0단계에서 확인한 것)

Claude Code 2.1.291에서 합성 값으로 확인했어요. 값은 출력하지 않고 "placeholder 모양이 들어 있는지"만 봤어요.

| 확인한 것 | 결과 |
| --- | --- |
| Mod가 가리는 지점 | `hooks/register.mjs`가 프롬프트 제출, 도구 출력, CLAUDE.md, 자동 컨텍스트, 대화 기록을 받아 탐지기(`mcp__pgdetector__scan_batch`)로 검사하고 가려요 |
| 훅을 하나 더 붙이는 방법 | `promptguard run -- --settings <파일>`. 런처는 `--` 뒤의 인자를 Claude Code로 넘겨요. 런처 코드를 고치지 않아도 돼요 |
| 그렇게 붙인 `UserPromptSubmit` 훅이 받는 프롬프트 | **Mod가 이미 가린 내용** (placeholder 모양이 들어 있음). 원문을 받을 수 없어요 |
| 그렇게 붙인 `PostToolUse` 훅이 받는 도구 출력 | **가리기 전 원문** (placeholder 모양 없음) |
| Mod가 탐지기를 부를 때의 `PreToolUse` 훅 | 입력(`tool_input.items`)에 가리기 전 글이 `source`(예: `user_prompt`, `claude_md`, `read_result`)와 함께 들어 있어요 |
| 훅 종류에 따른 지연 | 탐지기 호출은 한 턴에 30번 넘게 일어나요. node 스크립트 훅을 붙이면 한 턴에 약 4초, HTTP 훅은 0.1~0.5초가 늘어요 |
| 데모 서버가 꺼져 있을 때 | HTTP 훅도 node 훅도 세션을 붙잡지 않아요 |

그래서 프롬프트는 탐지기 호출에 붙인 **HTTP 훅**으로, 도구 출력과 세션 시작·종료는 **node 스크립트 훅**으로 받아요. `register.mjs`에 옵션을 넣는 방법은 필요하지 않았어요.

## 보안 경계

- 세션 연결(`/api/live/*`)은 환경 변수 `PG_DEMO_TOKEN`이 있을 때만 생겨요. 없으면 404예요.
- 받는 쪽(`POST /api/live/event`, `POST /api/live/hook`)은 이 컴퓨터에서, 이 서버 주소(`127.0.0.1:<포트>` 또는 `localhost:<포트>`)로, 토큰과 함께 온 요청만 받아요. 다른 Origin은 403, 토큰이 없거나 틀리면 401이에요.
- 이벤트 본문은 1MB까지예요(넘으면 413). 탐지기 호출을 그대로 받는 `/api/live/hook`만 런처의 한도와 같은 8MB까지 받아요.
- 원문은 메모리에 최근 50개 이벤트만 두고, 서버를 끄면 사라져요. 파일, 로그, 감사 기록에 쓰지 않아요. 화면에 띄우지 않는 글은 검사한 뒤 바로 버려요.
- `send.cjs`는 주소가 `127.0.0.1`이나 `localhost`가 아니면 보내지 않아요.
- 토큰은 환경 변수로만 넘겨요. 예외는 macOS와 Linux에서 서버를 새 창으로 띄울 때예요. 새 창은 환경 변수를 물려받지 못해서, 설정과 토큰을 담은 실행 파일(`.runtime/demo-live/server.sh`, 본인만 읽을 수 있음)을 잠깐 만들고 스크립트가 끝날 때 지워요.
- 화면이 가져가는 `GET /api/live/events`의 응답에는 원문이 들어 있어요(화면에 띄워야 하니까요). 토큰 없이도 이 컴퓨터의 같은 주소에서는 읽을 수 있어요. 그래서 합성 프로젝트 전용이에요.
- 명령이나 검색어가 들어가는 제목(`Bash(...)`, `Grep(...)`)에는 세션이 복원한 원래 값이 있을 수 있어요. 그 이벤트의 검사가 끝나기 전에는 도구 이름만 보여 주고, 끝난 뒤에는 값을 placeholder로 바꿔 보여 줘요.

## 확인 결과 (2026-12-09)

조건: Windows 11 노트북, Claude Code 2.1.291, 합성 프로젝트 `sample-protected-project`, 모델 자리는 가짜 API(파일 세 개를 차례로 읽고 답하는 모델)가 맡았어요. **배터리로 돌린 값이에요**(전원 미연결, 전원 계획 "균형 조정"). 시간은 전원을 연결하면 달라질 수 있으니 참고용이에요. 확인 스크립트: `node tests/e2e/demo_live.mjs [--rules-only] [--no-hooks] [--via cmd|sh]`.

프롬프트: "DB 연결이 실패하는 원인을 찾아줘. .env, config/database.json, logs/app.log를 확인해줘"

### 화면의 placeholder와 모델이 본 placeholder

| 이벤트 | 화면 | 모델이 본 것 | 같은가 |
| --- | --- | --- | --- |
| 프롬프트 | 없음 | 없음 | 같음 |
| `Read(.env)` | `[PASSWORD_2]` `[API_KEY_1]` `[TOKEN_1]` | `[PASSWORD_2]` `[API_KEY_1]` `[TOKEN_1]` | 같음 |
| `Read(config/database.json)` | `[PASSWORD_3]` `[PASSWORD_4]` | 모델에 가지 않음 (아래) | 비교할 수 없음 |
| `Read(logs/app.log)` | 이벤트 없음 | 세션이 거기까지 가지 못함 | — |

규칙만(`--rules-only`)과 ML+Verifier 둘 다 같은 결과였어요. 가려진 값이 모델로 간 것은 0건이에요.

- `[PASSWORD_1]`은 화면에 나오지 않아요. 세션이 프로젝트의 `CLAUDE.md`에서 가린 값이 그 번호를 먼저 가져가기 때문이에요. 처음에는 화면이 `.env`의 비밀번호를 `[PASSWORD_1]`로 보여 줘서 모델이 본 `[PASSWORD_2]`와 달랐고, 화면에 띄우지 않는 글도 같은 순서로 번호를 매기게 고친 뒤 같아졌어요.
- **`config/database.json`을 읽은 뒤의 요청은 Final Guard가 막아요**(`DETECTOR_FINDINGS: PASSWORD`). 그래서 세션이 거기서 끝나고 `logs/app.log`는 읽지 못해요. 훅을 붙이지 않아도(`--no-hooks`) 똑같이 막히므로 이 기능 때문이 아니에요. 규칙만 모드에서 확인한 원인: 값을 가린 뒤의 `...[PASSWORD_n]@demo-db.internal:<포트>/<DB 이름>`에서 credsweeper가 `<포트>/<DB 이름>` 부분(11자, 비밀값 아님)을 비밀번호로 봐요. 탐지기 쪽 일이라 여기서는 고치지 않았어요.
- 이때 화면의 Final Guard 칸은 규칙만 모드에서는 "차단"으로 실제와 같았지만, ML+Verifier 모드에서는 "가린 뒤 전송"으로 나와 실제(차단)와 달랐어요. 화면의 Final Guard는 데모 서버가 그 이벤트의 가린 글만 자기 설정으로 다시 검사한 결과이고, 실제 Final Guard는 요청 전체를 자기 탐지기로 검사하기 때문이에요.

### 걸린 시간

"화면"은 서버가 이벤트를 받은 때부터 브라우저에 원문이 뜰 때까지, "검사 끝"은 placeholder가 뜰 때까지예요(브라우저에서 잰 값, 화면은 0.3초마다 새 이벤트를 확인해요). "검사"는 서버가 그 이벤트를 검사한 시간이에요.

| 이벤트 | 규칙만: 화면 / 검사 끝 / 검사 | ML+Verifier: 화면 / 검사 끝 / 검사 |
| --- | --- | --- |
| 프롬프트 (67자) | 40ms / 47ms / 8ms | 238ms / 676ms / 672ms |
| `Read(.env)` (246자) | 163ms / 182ms / 18ms | 293ms / 1,417ms / 1,413ms |
| `Read(config/database.json)` (355자) | 17ms / 23ms / 16ms | 49ms / 2,112ms / 2,109ms |

ML+Verifier의 검사 시간에는 같은 순간에 세션 쪽 탐지기 두 개(Mod, Final Guard)가 같은 모델로 검사하는 부하가 섞여 있어요. 브라우저 없이 돌린 다른 실행에서는 249ms / 577ms / 880ms였어요.

데모 서버가 준비되기까지는 규칙만 약 6초, ML+Verifier 19~36초였어요.

### ML+Verifier 모드에서 Final Guard 제한 시간

> 아래 값은 Final Guard를 켜고 잰 것이에요. 지금 시연 스크립트는 Final Guard를 끄고 띄워요(위 "시연에서는 Final Guard를 꺼요").

이 PC에서 배터리로 돌렸을 때, 세션의 첫 요청(약 121KB)을 Final Guard가 검사하는 데 약 21초가 걸렸어요(둘째부터는 0.4~0.7초). 런처의 기본 제한 시간(`detectorTimeoutMs` 5000)으로는 첫 요청이 `DETECTOR_TIMEOUT`으로 막히고 다시 시도해도 계속 막혀서(11번, 약 335초) 세션이 진행되지 않았어요. 위 결과는 `PG_DETECTOR_TIMEOUT_MS=60000`을 주고 얻었어요. 훅을 붙이지 않아도 같았으므로(21.1초 대 21.6초) 이 기능 때문이 아니에요. 전원을 연결했을 때는 재지 못했어요. 시연 실행 스크립트는 이 값을 정하지 않아요.

### 훅을 붙인 채 Mod의 가리기와 복원

Mod는 고치지 않았어요. Claude Code 2.1.291에서 기존 e2e 다섯 개를 훅 없이 한 번, 데모 훅을 붙이고(`--settings`) 데모 서버를 켠 채로 한 번 돌렸어요.

| e2e | 확인 항목 | 훅 없이 | 훅 붙여서 |
| --- | --- | --- | --- |
| `gaps.mjs` | 25 | 통과 (51초) | 통과 (75초) |
| `contexts.mjs` | 45 | 통과 (93초) | 통과 (141초) |
| `restore_history.mjs` | 50 | 통과 (38초) | 통과 (58초) |
| `secret_dump.mjs` | 21 | 통과 (34초) | 통과 (45초) |
| `fail_closed.mjs` | 21 | 통과 (19초) | 통과 (23초) |

훅을 붙인 쪽에서 데모 서버는 이벤트 86개를 받았어요(훅이 실제로 동작했다는 뜻이에요). 기존 e2e 스크립트에는 Claude Code 인자를 더 넘기는 환경 변수(`PG_E2E_CLAUDE_ARGS`)만 더했고, 확인 항목은 바꾸지 않았어요. 시간이 늘어난 것은 세션마다 훅이 붙어서예요(배터리, 한 번씩만 돌린 값).

시연 실행 스크립트 두 개도 실제로 돌렸어요(`--via cmd`, `--via sh`, 규칙만): 서버가 뜨고, 세션이 훅과 함께 실행되고, 화면과 모델의 placeholder가 같았어요.

## 확인 결과 2: v6 번들과 오탐 옵션 (2026-12-09, `demo/presentation`)

조건: 같은 PC, **전원 연결**(충전은 멈춘 상태, 74%), Claude Code 2.1.291, gitleaks 8.30.1 켬, v6 번들 두 개(span 기준값 0.782, Verifier 0.0529), `PG_DETECTOR_PLACEHOLDER_KEY_FILTER=on`. 이 옵션의 코드는 #41에 있어서, 이 브랜치와 `fix/masked-uri-refind`를 합친 시연용 브랜치 `demo/presentation`에서 확인했어요. 위 "확인 결과"는 옛 번들과 옵션 없이 본 것이라 그대로 남겨 뒀어요.

### 시연 프롬프트가 끝까지 가는지

| 이벤트 | 화면 | 모델이 본 것 | 실제 판정 (화면 / 감사 기록) |
| --- | --- | --- | --- |
| 프롬프트 | 없음 | 없음 | 통과 / 통과 |
| `Read(.env)` | `[PASSWORD_2]` `[API_KEY_1]` `[TOKEN_1]` | 같음 | 통과 / 통과 |
| `Read(config/database.json)` | `[PASSWORD_3]` `[PASSWORD_4]` | 같음 | 통과 / 통과 |
| `Read(logs/app.log)` | `[PASSWORD_5]` `[TOKEN_2]` | 같음 | 통과 / 통과 |

- 규칙만과 ML+Verifier 둘 다 세 파일을 모두 읽고 답까지 갔어요(요청 4개, 차단 0). 가려진 값이 모델로 간 것은 0건이에요.
- 화면의 "실제 판정"은 네 이벤트 모두 감사 기록과 같았어요.
- 옵션을 끄면(`--no-key-filter`, 규칙만) 전처럼 `config/database.json` 뒤의 요청이 막히고(`DETECTOR_FINDINGS: PASSWORD`), 그때 화면의 실제 판정도 "차단"으로 감사 기록과 같았어요.

### Final Guard가 요청을 검사한 시간

> 아래 값은 Final Guard를 켜고 잰 것이에요. 지금 시연 스크립트는 Final Guard를 끄고 띄워요(위 "시연에서는 Final Guard를 꺼요").

`start-demo.cmd`로 띄운 값이에요(데모 서버, 훅 포함. 이때 스크립트에는 제한 시간 60초와 탐지기 예열이 있었고, 지금은 둘 다 뺐어요). 한 줄이 한 번의 실행이에요.

| | 첫 요청 (110~118KB) | 둘째 | 셋째 | 넷째 |
| --- | --- | --- | --- | --- |
| ML+Verifier 1 | 39.1초 | 1.2초 | 1.4초 | 1.0초 |
| ML+Verifier 2 | 43.8초 | 0.8초 | 1.0초 | 0.7초 |
| ML+Verifier 3 | 39.7초 | 1.2초 | 1.6초 | 1.0초 |
| 규칙만 1 | 173ms | 20ms | 38ms | 34ms |
| 규칙만 2 | 187ms | 40ms | 26ms | 26ms |
| 규칙만 3 | 242ms | 52ms | 48ms | 29ms |

- 전원을 연결해도 ML+Verifier의 첫 요청은 39~44초였어요(배터리에서 43.5초, 44.6초). 제품 기본 제한 5초로는 통과하지 못하고, 시연 스크립트의 60초 안에는 들어와요.
- 시작 스크립트 없이 바로 띄운 실행(`demo_live.mjs`)에서는 첫 요청이 18.7초(이날 처음 돌린 실행), 그 뒤 두 번은 32.5초, 32.4초, 훅 없이 36.0초였어요. 같은 조건에서도 19~44초로 흔들려요. 띄우는 방법보다는 PC가 계속 일을 한 뒤인지에 따라 달라지는 것으로 보이지만 원인은 따로 확인하지 않았어요.
- 예열은 Mod용 탐지기가 11~17초, Final Guard용이 25~34초 뒤에 준비됐고 검사 한 번은 0.1~0.5초였어요.

**첫 요청이 몇 개로 나뉘는지.** 118KB 요청 하나는 문자열 427개예요. 같은 글을 빼면 244개(107,673자)이고, Final Guard는 이 244개를 탐지기에 보내요(한 번에 256개까지). 그중 **242개가 ML을 타요.** 2,000자 이하인 232개는 통째로(34,552자), 2,000자를 넘는 10개는 단서 줄 주변만(22,560자) 읽어서 모델이 읽는 양은 모두 57,112자(252조각)예요. 타지 않는 2개는 빈 글 1개와, 길지만 단서 줄이 없는 글 1개예요. 244개 중 194개는 200자 이하예요.

**5분 쉬고 다음 프롬프트를 보냈을 때.** 한 세션에서 프롬프트를 보내고 300초 쉰 뒤 다음 프롬프트를 보냈어요(데모 서버와 훅 없이 런처만).

| | 첫 요청 | 둘째~넷째 | 5분 뒤 요청 |
| --- | --- | --- | --- |
| ML+Verifier | 40.6초 | 0.7초, 0.9초, 0.6초 | 0.6초 |
| 규칙만 | 338ms | 28ms, 28ms, 53ms | 20ms |

쉰 뒤에도 다시 느려지지 않았어요. Final Guard는 깨끗했던 글을 프로세스가 살아 있는 동안 기억해요(시간 제한이 없어요). 그래서 5분 뒤 요청에서도 새 글만 검사한 것으로 보여요.

### 예시 버튼 (v6, 화면에서 눌러 확인)

여섯 개를 세 번씩 눌렀고, 경로는 세 번 모두 같았어요. 시간은 화면 위쪽에 나오는 검사 시간이에요.

| 예시 | 값 | 경로 | 검사 시간 3번 |
| --- | --- | --- | --- |
| DB 오류 디버깅 | 2 | 둘 다 강한 후보 | 667 / 681 / 666ms |
| 키가 섞인 설정 | 4 | 넷 다 강한 후보 | 1,087 / 1,248 / 1,189ms |
| 거르기 · Verifier | 5 | 강한 후보 4, `API_KEY`는 애매한 후보 → Verifier 0.000 → 원문 유지 | 971 / 868 / 1,020ms |
| 셸 명령 | 3 | 셋 다 강한 후보 (`mysql -p`는 shell-aware만) | 741 / 785 / 764ms |
| 문장 속 비밀번호 | 3 | 셋 다 ML만 걸림. 첫째와 셋째는 강한 후보, 둘째는 애매한 후보 → Verifier 1.000 → 가림 | 765 / 772 / 825ms |
| 긴 로그 | 2 | 둘 다 강한 후보 | 661 / 760 / 601ms |

- **문장 속 비밀번호**의 둘째 값은 프로세스를 새로 띄워 5번 돌려도 매번 같은 길(ML 0.99 → 애매한 후보 → Verifier 1.000 → 가림)이었어요. ML 점수가 강한 후보 기준(0.99) 바로 아래라 다른 PC에서는 강한 후보로 바뀔 수 있지만 결과는 어느 쪽이든 "가림"이에요. 규칙만 모드에서는 이 예시에서 0개가 잡혀요.
- ML이 같이 건 값은 19개 중 15개예요. ML만 건 값은 "문장 속 비밀번호"의 3개뿐이에요.
- "필터 제외" 칸을 보여 줄 줄을 "거르기 · Verifier"에 더하려고 세 줄을 시험했지만 넣지 않았어요. `password = self.password`와 `token = get_token()`은 자체 규칙 어댑터가 스스로 걸러(`assignment_reference`, `assignment_code`) 순서도 아래에 개수로만 나오고, 다른 모듈은 잡지 않아요. `pw = os.environ["DB_PASS"]`는 CredSweeper가 `DB_PASS`를 잡아 애매한 후보 → Verifier 0.000 → 원문 유지로 가요. 셋 다 "필터 제외" 칸으로는 나오지 않았어요.
- ML 탐지는 주변 글에 따라 달라져요. 표 한 줄의 값은 혼자서는 잡히지만 뒤에 `sshpass` 줄을 붙이면 처음에는 놓치고 가린 뒤 다시 검사할 때 잡혔어요(화면에는 "차단"). CSV 한 줄의 값은 다른 줄과 합치면 아예 놓쳤어요. 그래서 이 두 모양은 예시에 넣지 않았어요.

### 테스트

`demo/presentation`에서: `tests/detector` 273개, `tests/eval` 36개, `tests/demo-ui` python 48개와 node 17개, `npm test` 228개 통과. Claude Code 2.1.291에서 기존 e2e 다섯 개(gaps 25, contexts 45, restore_history 50, secret_dump 21, fail_closed 21개 항목) 통과. Mod는 고치지 않았어요.

## 한계

- 실패한 도구 호출(예: 없는 파일 읽기)은 Claude Code가 PostToolUse를 부르지 않아서 이벤트가 생기지 않아요.
- Final Guard의 실제 판정은 요청 전체에 대한 것이에요. 그 요청에 실린 다른 글(예: 앞 턴의 도구 출력) 때문에 막혀도 이번 이벤트에 "차단"으로 붙어요. 시각으로 잇기 때문에, 한 요청의 검사가 끝나기 전에 다음 이벤트가 오는 드문 경우에는 판정이 한 칸 밀릴 수 있어요.
- 번호는 데모 서버가 세션과 같은 글을 같은 순서로 검사해서 맞춰요. 서버와 세션의 탐지기 설정이 다르거나(스크립트로 띄우면 같아요), 훅이 제한 시간(0.3초)을 넘겨 글 하나가 빠지면 그 뒤 번호가 어긋날 수 있어요.
- 세션 도중에 데모 서버를 다시 띄우면 번호가 1부터 다시 시작해서 세션과 달라져요. 세션도 다시 띄워 주세요.
- 이벤트는 최근 50개만 남아요.
- macOS와 Linux용 `start-demo.sh`는 Windows의 Git Bash에서만 돌려 봤어요(새 창 없이). macOS의 Terminal 새 창과 Linux 터미널 경로는 실행해 보지 못했어요.
