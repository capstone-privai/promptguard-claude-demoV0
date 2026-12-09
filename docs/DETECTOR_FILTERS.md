# 탐지기 거르기 (`PG_DETECTOR_FILTERS`, `PG_DETECTOR_FILTER_DUMMY`)

## 왜

정우의 0단계 오탐 분석(promptguard-data `eval/stage0-fp-analysis`, `metric-detection/results/stage0_fp_20261115/`)에서 오탐의 출처는 두 가지였다.

- **실제 트래픽(openhands, SWE-Gym):** 오탐은 대부분 자체 규칙 `secret-assignment`가 냈다. 비밀 자리에 변수·속성 참조, 함수 호출, 코드 표현식, 템플릿이 온 경우다.
- **CredData의 재마스킹 오탐:** `secret-assignment`와 CredSweeper `Password`가 HTML·코드 조각을 비밀로 잡고, 그 값이 반복돼 생겼다.

모양만 보고 재마스킹을 거르는 방식(PR #22 admitted)은 짧은 진짜 비밀번호까지 빼서 recall이 3%p 떨어졌다. 그래서 여기서는 길이와 상관없이 **구조상 비밀일 수 없는 값**만 거른다.

## 무엇을 거르나

`PG_DETECTOR_FILTERS`는 release/defaults-1120부터 기본 `on`이다(정우 측정: 실제 트래픽 오탐 약 −30%, 새로 놓친 정답 0). `PG_DETECTOR_FILTERS=off`를 주면 #23 이전과 결과가 같다. `PG_DETECTOR_FILTER_DUMMY`는 기본 `off`다.

| 설정 | 이름 | 걸러지는 값 | 예 |
|---|---|---|---|
| `PG_DETECTOR_FILTERS=on` | `assignment_reference` | `secret-assignment`만: 값이 속성 참조 (`self.`, `config.` 같은 받는 쪽으로 시작하거나, 마지막이 password·token·key 같은 이름) | `self.password`, `config.db.password`, `settings.SECRET_KEY` |
| | `assignment_code` | `secret-assignment`만: 값이 식별자의 호출이나 인덱스이고, 따옴표 인자가 모두 키 이름 | `get_token()`, `os.getenv(`, `request.headers[` |
| | `assignment_template` | `secret-assignment`만: 값이 템플릿. 따옴표 안에서도 거른다 | `{{vault_password}}`, `"%(secret_key)s"` |
| | `html_fragment` | 모든 탐지기: HTML 엔티티나 알려진 HTML 태그, 그 사이에 글자·공백·`/`만 있는 값 | `&lt;/p&gt;`, `</p>`, `<pre><code>`, `&#39;` |
| | `css_value` | 모든 탐지기: CSS 키워드, `px`·`em`·`rem`·`vh`·`vw`·`%` 길이, 닫는 괄호까지 있고 안이 CSS 값인 함수 | `:unset`, `!important`, `12px`, `50%`, `rgba(0,0,0,0.5)`, `var(--main-color)`, `calc(100% - 12px)` |
| | `template` | 모든 탐지기: 템플릿과 자리표시자 | `{{ x }}`, `{% x %}`, `${X}`, `#{x}`, `<db-password>`, `%(x)s`, `{x}`, `[PASSWORD_1]`, 그리고 [공개 접두어 표](PLACEHOLDER_PUBLIC_PREFIXES.md)의 접두어 + 자리표시자(`sk_live_[TOKEN_1]`). 뒤의 것은 전에는 `code_fragment`(열린 인덱스)로 셌다. 걸러지는 것은 같고 집계 이름만 바뀌었다 |
| | `code_fragment` | 모든 탐지기: `(`나 `[`로 끝나는 식별자, 또는 닫혔는데 안에 코드만 있는 호출·인덱스(아래) | `function(`, `attributes[`, `get_token()`, `options['password']`, `os.environ["DB_PASS"]`, `config.get("db.password")` |
| `PG_DETECTOR_FILTER_DUMMY=on` (따로) | `dummy_value` | 모든 탐지기: 자리표시 모양만 (정확히 일치하는 목록과 명시적 패턴) | `<password>`, `replace_me`, `your_api_key_here`, `<your-token>`, `xxxxxxxx`, `********`, `REDACTED` |

**ML 어댑터의 짧은 스팬 (`ml_short_*`)**

위 구조 거르기와 별개로, ML 어댑터(ml-span, ml-v9, ml-qwen)는 자기가 찍은 짧은 스팬(`min_value_length` 6자 미만) 중 값 전체가 아래 모양인 것을 스스로 버리고 같은 집계에 이름별 개수만 더한다. `PG_ML_SHORT_VALUES`가 `strong`·`keep`일 때만이고, `drop`과 6자 이상 스팬에는 적용하지 않는다. 구조 거르기(`STRUCTURE`)는 그대로다. 자세한 내용은 [ML adapter 문서](ML_ADAPTERS.md)에 있다.

| 이름 | 버리는 값 (전체가 일치할 때만) | 예 | 통과하는 예 |
|---|---|---|---|
| `ml_short_literal` | `null`, `none`, `nil`, `undefined`, `true`, `false` (대소문자 무시). 바로 앞뒤가 따옴표면 문자열 값이라 남긴다 | `null`, `None`, `true` | `"true"`, `nulls` |
| `ml_short_shell_variable` | `$NAME`, `$1`, `%NAME%` | `$PW`, `$1`, `%PW%` | `p$w`, `$` |
| `ml_short_mask` | `*`, `x`, `X`, `#`, `-` 중 한 글자가 3번 이상 반복 | `***`, `xxxx`, `###` | `x9x`, `xXx`, `**` |
| `ml_short_format` | `%s`, `%d` | `%s` | `%sd` |
| `ml_short_placeholder` | 꺾쇠 안에 영문자·숫자·`_`·`-`만 | `<pw>`, `<a-b>` | `<>` |

집계는 다른 이름들처럼 구조 거르기나 더미 거르기가 켜져 있을 때 결과의 `filtered`에 나온다. 둘 다 끄면 버리기는 하되 개수는 나오지 않는다.

**어떤 값을 거르고 어떤 값을 남기나**

- **코드 조각:** 닫힌 괄호·대괄호 안에는 비어 있음, 식별자·속성 참조, 따옴표로 감싼 키 이름, 이들의 쉼표 목록만 올 수 있다. 그 밖의 문자가 있으면 통과한다. 예를 들어 `Xk9(mZ!q#2)`, `S3cr3t(!)`는 통과한다.
- **키 이름:** 환경변수 이름(`[A-Z_][A-Z0-9_]*`, 예 `DB_PASS`)이나, 숫자 없는 소문자 단어를 `.` `_` `-`로 이은 것(`[a-z]+(?:[._-][a-z]+)*`, 예 `db.password`)뿐이다. 8자 이상 16진수는 글자만 있어도(`deadbeefcafe`) 키 이름이 아니다.
- **따옴표 인자:** 키 이름이 아닌 따옴표 인자가 하나라도 있으면 거르지 않는다. 16진수, 숫자·글자가 섞인 값, 그 밖의 문자가 든 값이 여기에 든다. `os.getenv("DB_PASS", "<비밀>")`, `options['<비밀>']`, `String("<32자 hex>")`가 그 예다. `secret-assignment`는 값이 따옴표 앞에서 끊기므로, 같은 줄에서 닫히는 호출 전체로 판정한다.
- **숫자만 든 괄호:** `Hunter(2)`, `Summer[2024]`, `Pass(12, 34)`처럼 숫자만 든 괄호는 코드와 비밀번호를 구분할 수 없어 거르지 않는다.
- **CSS 함수:** 닫는 괄호까지 있고 안이 CSS 값 모양일 때만 거른다. `var(Xk9!q`, `url(Xk9!q)`, `calc(Xk9!)`는 통과한다.
- **CSS 길이 단위:** `px`, `em`, `rem`, `vh`, `vw`, `%`만 본다. `19951231s`, `300ms`, `12deg`처럼 다른 단위로 읽히는 값은 통과한다.
- **따옴표 안의 값 (`secret-assignment`):** 문자열 리터럴로 본다. `"Admin.Master.Key"`, `'alpha.bravo.charlie'`, `"get_token()"`은 참조·코드로 거르지 않는다. 템플릿(`"{{ x }}"`, `"%(name)s"`)만 따옴표 안에서도 거른다.
- **.env 형식 값 (`secret-assignment`):** 줄 맨 앞(또는 `export` 뒤)의 대문자 키에 `=` 앞뒤 공백이 없는 줄은 따옴표가 없어도 리터럴로 본다. 예를 들어 `DB_PASSWORD=alpha.bravo.charlie`다. 템플릿만 거른다.
- **그 밖의 따옴표 없는 값:** 참조·코드·템플릿을 모두 판정한다. 점으로 나뉜 덩어리가 3개 이상이라는 것만으로는 참조로 보지 않는다. 첫 덩어리가 알려진 receiver(`self`, `config`, `settings` 등)이거나 마지막 덩어리가 비밀 단어일 때만 참조다. 그래서 `password = alpha.bravo.charlie`는 통과하고 `config.db.password`, `self.password`는 걸러진다.
- **그 밖에 통과하는 값:** `p@ss(w0rd`, `Tr0ub&dor`, `a<b>c!9`, `my&lt!pass9`처럼 위 구조와 맞지 않는 값이다.
- **흔한 비밀번호와 약한 기본 비밀번호:** `password123`, `admin123`, `letmein2026`, 그리고 `changeme`, `change_me`, `change-me`, `changeit`, `dummy`는 `dummy_value`도 거르지 않는다. 라벨 가이드 결정 3에 따라 약한 기본 비밀번호는 가려야 하는 값이다.
- **판정 방법:** 탐지기 묶음의 거르기는 값 앞뒤의 따옴표와 공백을 뗀 문자열로 판정한다. 길이는 어디에서도 기준이 아니다.

## 자리표시자를 키로 읽은 탐지 (`PG_DETECTOR_PLACEHOLDER_KEY_FILTER`, 기본 `off`)

이미 가린 글을 다시 검사하면 CredSweeper의 키워드 규칙(`Password` 등)이 자리표시자 이름 속의 `PASSWORD`를 키로, 그 뒤의 `:`를 대입 기호로, 그 다음 글을 값으로 읽는다. 그래서 가린 접속 주소 `postgresql://demo_reader:[PASSWORD_1]@demo-db.internal:5440/orders`에서 `5440/orders`가 PASSWORD로 다시 잡힌다. Mod가 도구 출력을 가린 직후에는 Final Guard가 이 구간을 보고 요청을 막고, 가린 글이 Mod의 입력으로 다시 들어오면 Mod가 포트 자리를 한 번 더 가린다.

값(`5440/orders`)은 평범해서 값의 모양을 보는 위 거르기로는 가릴 수 없다. 원인은 키다. `on`이면 CredSweeper 어댑터가 넘긴 키 낱말의 위치를 보고, **키 낱말이 서 있는 자리가 모두 PromptGuard 자리표시자 안**인 탐지를 버린다(집계 이름 `placeholder_key`).

- **자리표시자로 치는 것:** `[종류_번호]`와 부분 재마스킹 표시 `[종류_번호_PART]`뿐이다(`\[[A-Z][A-Z0-9_]*_\d+(_PART)?\]`). 대괄호 없는 `PASSWORD_1`, `${DB_PASSWORD}`, `{PASSWORD_1}`, `[password_1]`, `[PASSWORD]`는 대상이 아니어서 옵션을 켜도 결과가 그대로다.
- **바뀌는 범위:** 자리표시자가 들어 있는 글의 CredSweeper 탐지뿐이다. 키 위치를 넘기는 어댑터가 CredSweeper뿐이고, 키 낱말이 자리표시자 밖에도 있으면(`password [PASSWORD_1]: 값`) 버리지 않는다. 자리표시자가 없는 글은 어댑터별 탐지까지 옵션 켬/끔이 같다(테스트로 고정).
- **순서:** 다른 거르기와 같은 자리(합집합과 투표 전)에서 버리므로, 버린 후보는 검증기로 가지 않는다. 고신뢰 규칙은 여기서도 거르지 않는다.
- **감수한 손해 (2026-12-09 결정):** `[PASSWORD_1]: <비밀>`처럼 자리표시자를 키 삼아 바로 뒤에 진짜 비밀이 오는 줄에서는 CredSweeper의 표를 잃는다. 규칙 탐지기만 쓸 때는 그 값을 잡는 탐지기가 CredSweeper뿐이라 값이 잡히지 않는다. 가린 주소 옆에 따로 있는 비밀(다른 줄, 둘째 주소, 자기 키가 있는 값)은 그대로 잡는다.
- **두 프로세스:** Mod용과 Final Guard용 worker가 같은 값을 받아야 한다. 켠 worker는 `filter_settings`에 이 이름을 `on`으로 알리고(끈 worker의 답은 옵션이 생기기 전과 같다), 한쪽만 켜져 있으면 런처가 다른 거르기 설정과 똑같이 경고한다.

0단계에서 확인한 모양(규칙 탐지기만, 옵션 끔 → 켬):

| 모양 | 끔 | 켬 |
|---|---|---|
| 포트 + 경로, 포트만, 포트 + 쿼리, 포트 + 한 글자 경로, 포트 + `/` | `5440…` 구간 1건 | 0건 |
| postgres, mysql, redis, rediss, mongodb, amqp, https, http, ftp (포트 있음), 사용자 없는 redis | 1건 | 0건 |
| `.env` 줄, 따옴표, JSON 값, YAML, 문장 안, 로그 줄, Read 도구의 줄 번호가 붙은 파일 | 1건 | 0건 |
| `[PASSWORD_12]`, `[DB_PASSWORD_1]`, `[PASSWORD_1_PART]`, IPv6 호스트 | 1건 | 0건 |
| 주소가 아닌 글: `[PASSWORD_1]: rotated …`, `… with [PASSWORD_1]: attempt=3`, `user:[PASSWORD_1]@host:5440` | 1건 | 0건 |
| 경로만, 포트·경로 없음, 포트 + 긴 경로, 포트 없는 https, 다른 종류(`[TOKEN_1]` 등) | 0건 | 0건 |
| 우리 형식이 아닌 것: `PASSWORD_1`, `${DB_PASSWORD}`, `{PASSWORD_1}`, `(PASSWORD_1)`, `[password_1]`, `[PASSWORD]` | 그대로 | 그대로 |

테스트: `tests/detector/test_placeholder_key_filter.py`.

## 거르기와 별개인 탐지 범위 확대: 조회 호출의 기본값

`secret-assignment`는 비밀 이름의 키에 아래 조회 호출이 오면, 따옴표 기본값을 비밀 후보로 낸다. 거르기를 켜든 끄든 같다.

- **첫 번째 인자(키):** 식별자이거나 따옴표 안이 키 이름이어야 한다. 키 이름이 아니면(`os.getenv("Xk9!q#2", …)`) 조회 호출로 보지 않는다.
- **두 번째 인자(기본값):** 키가 아니라 값이다. 그래서 모양과 상관없이 후보로 낸다. `changeme`, `postgres`, `admin`, `default`, `DEFAULT_PASS`도 낸다.
- **후보에서 빼는 기본값:** 빈 문자열, `None`·`null`·`undefined`, 템플릿(`${X}`)이다. `PG_DETECTOR_FILTER_DUMMY=on`이면 `dummy_value` 목록의 자리표시 값(`<password>`, `your_*_here`, `xxx…`)도 뺀다.
- **호출 앞부분:** 기본값을 후보로 낼 때는 `os.getenv(` 같은 호출 앞부분을 따로 내지 않는다. 거르기를 켜면 `assignment_code`로 센다.
- **탐지기 묶음 거르기:** `code_fragment`도 기본값이 값인 조회 호출(`os.getenv("DB_PASS", "changeme")`)을 코드로 보지 않는다.

대상 조회 호출은 다음과 같다.

- `os.getenv(..., "…")`
- `os.environ.get(..., "…")`
- `process.env.X || "…"`, `process.env.X ?? "…"`
- `config.get(..., "…")`
- 기본값은 위치 인자든 키워드 인자(`default="…"`, 예: `os.getenv("DB_PASS", default="postgres")`)든 같은 규칙과 같은 예외를 따른다.

이전에는 다음과 같았다.
- **거르기를 켠 경우:** 호출(`os.getenv(`)을 통째로 코드로 거르면서, 기본값의 비밀도 같이 버렸다.
- **거르기를 끈 경우:** `os.environ.get`과 `process.env`는 자리표시 규칙(`PLACEHOLDER`)에 걸려 아예 보지 않았다. `os.getenv`·`config.get`은 호출 앞부분(`os.getenv(`)을 비밀로 냈다.

이제는 켜든 끄든 기본값 하나만 후보로 낸다.

**측정 주의:** 이 변경으로 off 기준선도 바뀐다.
- off에서도 조회 호출의 기본값을 잡는다. `os.environ.get`·`process.env`는 새로 잡고, `os.getenv`·`config.get`도 호출 앞부분 대신 기본값을 낸다.
- 따라서 off와 on의 차이에는 이 탐지 확대가 들어 있지 않다.
- 이전 측정값(예: CredData-trajectory 668c2c1)과 비교할 때는 off도 다시 돌려야 한다.

## 어디서 거르나

거르기는 `pgdetector`의 `Detector.collect()` 안에 있다. 모든 탐지기의 결과를 투표와 병합(합집합) 전에 거른다.

- Native Mod와 Final Guard는 각자 탐지기 프로세스를 띄우지만, 둘 다 같은 `pgdetector`를 쓴다. 같은 설정이면 같은 텍스트를 같은 결과로 판단한다(`tests/final-guard/detector_filters_real.test.cjs`). 한쪽에만 거르기를 넣으면, Mod가 통과시킨 값을 Guard가 422로 막게 된다.
- `collect()`가 거른 뒤의 결과를 돌려주므로, `collect()`를 기록하는 정우의 채점기(`per_finding.jsonl`)도 거른 뒤의 결과를 본다.
- 응답의 각 item에는 `filtered: {이름: 개수}`가 붙는다. 이름별 개수만 있고 값은 없으며, 설정이 꺼져 있으면 이 필드가 없다.

### 두 프로세스에 같은 값을 준다

Native Mod의 탐지기(Transform)와 Final Guard의 탐지기(Verification)에는 `PG_DETECTOR_FILTERS`와 `PG_DETECTOR_FILTER_DUMMY`를 **같은 값으로** 줘야 한다. Mod 쪽만 켜면 Mod가 통과시킨 값을 Guard가 422로 막는다.

- **`promptguard run`:** 두 프로세스가 같은 환경변수를 물려받으므로 실행 환경에 한 번만 주면 된다.
- **설정이 다를 때:** 각 탐지기는 준비 응답(`/ready`의 `filter_settings`)에 두 설정을 on/off로 알린다. 런타임은 시작할 때 둘을 비교한다. 다르면 경고를 낸다(설정 이름만, 값 없음). 그러면 Final Guard가 막을 때 422 응답의 `message`에 "필터 설정 불일치: <설정 이름>"을, `filter_settings_mismatch`에 그 이름 목록을 적는다.
- **프로세스를 따로 띄울 때:** 두 프로세스를 직접 띄우는 경우에도 같은 값을 줘야 한다.

## 고신뢰 규칙은 거르지 않는다

`src/detector/high-confidence-rules.json`의 18개 (탐지기, 규칙) 쌍이 찾은 값은 어느 거르기에도 걸리지 않는다. 목록은 PR #22(`fix/remask-admission`)의 `src/native-mod/remask-admission.json`과 같다. 기준은 `rules.csv` 형식 탐지 그룹, ML 끔에서 precision 0.90 이상, 탐지 10건 이상, 혼자 낸 오탐 2% 이하다.

**위치를 `src/detector/`로 정한 이유:**
- 규칙 이름은 탐지기가 정하는 이름이다.
- 거르기는 탐지기 안에서 이 목록을 읽는다.
- Native Mod도 PR #21의 접두어 표처럼 `$.plugin.root`에서 상대 경로(`../detector/high-confidence-rules.json`)로 같은 파일을 읽을 수 있다. #22는 자기 사본 대신 이 파일을 읽도록 바꾸면 된다.

## 측정 (정우)

`eval/integration-1118`부터는 `scripts/eval_integration/run.py`가 #23·#24·#26의 설정을 한 번에 돌려 한 표로 낸다. 실행 방법과 표의 열은 README의 "통합 측정"에 있다. 이 PR의 `scripts/detector_filters/run_eval.py`·`compare.py`는 그 실행기로 옮겨 합쳤다(`filters.jsonl` 기록은 `scripts/eval_integration/instrument.py`에 그대로 있다).

**채택 기준 (b):** CredData-trajectory test에서 덮은 recall 손실이 off 대비 1%p 이내이고, F2가 프로토타입 0.816 이상이어야 한다. 통합 표의 3번(+FILTERS)과 2번(전부 off)을 비교한다. 못 넘으면 "새로 놓친 정답" 표에서 거르기 이름과 탐지기:규칙별로 원인을 본다.
