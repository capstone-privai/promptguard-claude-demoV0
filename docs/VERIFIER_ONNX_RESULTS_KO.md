# 검증기(mmBERT-small)를 fp32 ONNX로 돌렸을 때: 동일성과 지연

2026-11-29, main `5013f28`에서 측정했습니다. 측정만 했고 제품 코드는 고치지 않았습니다.

**결론: 이 노트북에서 fp32 ONNX는 PyTorch보다 빠르지 않았습니다.** 점수와 판정은 같았습니다.

| | PyTorch | ONNX fp32 (스레드 2) | ONNX fp32 (스레드 기본) |
|---|---|---|---|
| 호출 1회 p50, 전원 연결 | 343 / 360 ms (반복 측정) | 328 / 359 ms (반복 측정) | 1,039 ms (30분 측정. 같은 측정의 PyTorch 470 ms의 2.2배) |
| 호출 1회 p50, 배터리 | 514 ms | 605 ms | 825 ms |
| 판정이 PyTorch와 다른 후보 (358개 중) | 기준 | 0 | 0 |

- **스레드 2:** 전원 연결 상태에서 PyTorch와 차이가 없습니다(두 번씩 잰 값이 서로 겹칩니다). 배터리에서는 18% 느리게 나왔지만 한 번 잰 값입니다.
- **스레드 기본:** 전원 상태와 상관없이 PyTorch보다 느립니다. 게다가 그 호출 0.5초 뒤의 다음 호출까지 3.5배쯤 느리게 만들었습니다(아래 "교차 측정").
- **값이 흔들립니다.** 전원 연결 상태의 30분 측정에서는 같은 PyTorch가 470ms로, 직후 반복 측정에서는 343~360ms로 나왔습니다. 10~30% 차이는 이 측정으로 가릴 수 없습니다.
- 이 번들은 traj-combined 버전이라 기존 성능 표의 검증기와 다른 모델입니다. 지연과 동일성만 봤고 정확도는 비교하지 않았습니다.

## 무엇을 쟀나

- **번들:** `verifier-traj-combined-mmbert-small/model` (`PG_VERIFIER_BUNDLE`로 지정). `ModernBertForSequenceClassification`, 파라미터 1.406억 개, 22층, hidden 384, 창 256토큰. 모델 버전 `verifier-traj-combined-mmbert-small-v0`.
- **호출 방식:** 탐지기가 부르는 그대로입니다. 글 하나를 검사할 때 애매한(ambiguous) 후보가 있으면 `CandidateVerifier.score(text, source, 애매한 후보들)`을 한 번 부릅니다. 후보는 8개씩 묶어 모델에 넣습니다.
- **ONNX 백엔드:** 같은 `CandidateVerifier`에서 모델의 forward만 ONNX 세션으로 바꿨습니다. 후보 레코드 만들기, 토크나이저, 묶음 크기, softmax는 제품이 쓰는 코드 그대로입니다.
- **후보:** 합성 글 200개를 제품 탐지기(credsweeper, gitleaks, promptguard-rules, shell-aware, ML 꺼짐, `--policy verifier`)로 검사해, 앙상블이 검증기에 넘기는 호출을 그대로 받아 적었습니다.
  - 글은 이 저장소로 만든 도구 출력 모양의 글(600~6,000자, PR #19의 `ml_bench.corpus`)에 합성 줄 3~6개를 끼운 것입니다.
  - 애매한 후보가 있는 글 176개, 애매한 후보 358개(호출당 1~5개, 중앙값 2). strong 후보는 394개였고 검증기에 가지 않습니다.
- **스크립트:** `tests/performance/verifier_bench.py`. PR #19(`perf/ml-quantize`)의 `tests/performance/ml_bench.py`를 그대로 가져와 글 만드는 부분을 재사용했습니다. `ml_bench.py`는 ml-span 모델만 잽니다.

## 0단계: 미리 확인한 것

- **검증기 클래스 (모델 저장소 `privai_model.verifier.runtime.CandidateVerifier`):**
  - 불러오기: `bundle.json`을 읽고 `AutoTokenizer`와 `AutoModelForSequenceClassification`(eager attention)으로 불러옵니다.
  - 입력: 글, 검사 출처(source), 탐지기 후보(UTF-16 위치, 근거, strength). 학습 때 쓴 코드(`candidate_records`)로 후보 레코드를 만듭니다.
  - 출력: 후보마다 P(MASK). softmax의 1번 클래스입니다.
  - 문턱: `bundle.json`의 `thresholds` 중 `deployment_recall_target`(0.99)에 해당하는 값 0.001144. 점수가 이 이상이면 가립니다. 번들에는 recall 0.95용 문턱 0.9896도 들어 있습니다.
- **가중치:** 번들 폴더에 `model.safetensors` 536MB가 실제로 있습니다(LFS 포인터 아님).
- **ONNX 내보내기:** torch 2.15.0(CPU)에서 `torch.onnx.export(dynamo=False, opset 18)`로 됩니다. 6~9초, 결과 537MB. 양자화는 하지 않았습니다.
- **이 PC에서 막혔고 우회한 것:**
  - 모델 저장소 체크아웃이 예전 커밋(8409923)이라 `privai_model/verifier`가 없습니다. 체크아웃은 건드리지 않고, origin/main(ce4ccd3)의 `src`만 git에서 꺼내 `.runtime` 아래에 풀어 썼습니다(`verifier_bench.py model-src`).
  - 검증기 런타임이 scikit-learn을 import하는데 공용 `.venv`에 없습니다. onnx, onnxscript, scikit-learn을 `.runtime` 아래에 `pip --target`으로 설치해 `PYTHONPATH`로 썼습니다. `.venv`는 그대로입니다. 지금 `.venv`만으로는 이 PC에서 `--policy verifier`가 뜨지 않습니다.

## 동일성

| 비교 | 후보 수 | 점수 차이 최댓값 | 점수 차이 평균 | 문턱 | PyTorch 통과 / 기각 | 판정이 다른 후보 |
|---|---|---|---|---|---|---|
| PyTorch 대 ONNX (스레드 기본) | 358 | 2.09e-05 | 4.06e-07 | 0.001144 (recall 0.99, 배포) | 333 / 25 | 0 |
| PyTorch 대 ONNX (스레드 기본) | 358 | 2.09e-05 | 4.06e-07 | 0.9896 (recall 0.95) | 259 / 99 | 0 |
| PyTorch 대 ONNX (스레드 2) | 358 | 2.09e-05 | 4.06e-07 | 0.001144 (recall 0.99, 배포) | 333 / 25 | 0 |
| PyTorch 대 ONNX (스레드 2) | 358 | 2.09e-05 | 4.06e-07 | 0.9896 (recall 0.95) | 259 / 99 | 0 |

- 통과는 점수가 문턱 이상이라 가리는 것, 기각은 가리지 않는 것입니다.
- 스레드 수는 점수에 영향을 주지 않았습니다(두 ONNX 설정의 차이 값이 같습니다).
- **여유는 크지 않습니다.** 문턱에 가장 가까운 PyTorch 점수는 배포 문턱에서 9.6e-05, 0.9896 문턱에서 2.0e-05 떨어져 있었습니다. 뒤의 것은 점수 차이 최댓값(2.09e-05)과 같은 크기입니다. 이번 358개에서는 판정이 갈리지 않았지만, 후보가 많아지면 문턱 바로 옆에서 갈리는 경우가 나올 수 있습니다.
- PyTorch 점수 분포: 최솟값 3.2e-09, 중앙값 0.9990, 최댓값 0.99999. 0.01 미만 32개, 0.99 초과 258개입니다.

## 지연

검증기 호출 1회(`CandidateVerifier.score`)의 시간입니다. 워밍업 20회 뒤 200회, 호출 사이 0.5초. 받아 적은 호출 176개를 순서대로 돌려 썼고, 잰 200회에 든 후보는 413개입니다(호출당 평균 2.1개). 백엔드마다 별도 프로세스에서, 표의 순서대로 쟀습니다.

### 전원 연결 (AC, 충전 중 49% → 77%)

| 백엔드 | 단독 p50 | 단독 p90 | 탐지기와 함께 p50 | 탐지기와 함께 p90 |
|---|---|---|---|---|
| PyTorch (스레드 8) | 470 ms | 948 ms | 468 ms | 788 ms |
| ONNX fp32 (스레드 기본) | 1,039 ms | 2,027 ms | 1,292 ms | 2,335 ms |
| ONNX fp32 (스레드 2) | 334 ms | 676 ms | 386 ms | 653 ms |

- 이 표만 보면 스레드 2가 PyTorch보다 29% 빠르지만, **아래 반복 측정에서는 그 차이가 나오지 않았습니다.** 이 측정은 30분이 걸렸고 그동안 충전 중이었으며(49% → 77%) 다른 앱(메신저, 브라우저)도 떠 있었습니다. PyTorch를 가장 먼저 쟀습니다.
- 스레드 기본은 탐지기와 함께 잰 호출 하나가 4.6초로, 검증기 단계의 제한 시간 4초를 넘겼습니다. 제품이었다면 그 요청의 애매한 후보를 모두 가립니다(fail-closed).

**반복 측정 (전원 연결, 80%):** PyTorch와 스레드 2만, 각각 별도 프로세스에서 단독으로, 번갈아 두 번씩(워밍업 20회 뒤 60회) 쟀습니다.

| 순서 | 백엔드 | p50 | p90 |
|---|---|---|---|
| 1 | ONNX fp32 (스레드 2) | 328 ms | 625 ms |
| 2 | PyTorch | 360 ms | 649 ms |
| 3 | ONNX fp32 (스레드 2) | 359 ms | 631 ms |
| 4 | PyTorch | 343 ms | 615 ms |

- 두 백엔드의 값이 서로 겹칩니다. **전원 연결 상태에서 스레드 2와 PyTorch는 차이가 없습니다.**
- 같은 PyTorch가 위 표에서는 470ms, 여기서는 343~360ms입니다. 30분 측정 중 조건이 변했다는 뜻이고, 위 표에서 백엔드끼리의 10~30% 차이는 믿을 수 없습니다. 스레드 기본이 2배 넘게 느린 것은 그 범위를 벗어납니다.

### 배터리 (40% → 34%, 절전 모드 아님)

| 백엔드 | 단독 p50 | 단독 p90 | 탐지기와 함께 p50 | 탐지기와 함께 p90 |
|---|---|---|---|---|
| PyTorch (스레드 8) | 514 ms | 869 ms | 696 ms | 1,023 ms |
| ONNX fp32 (스레드 기본) | 825 ms | 1,293 ms | 895 ms | 1,322 ms |
| ONNX fp32 (스레드 2) | 605 ms | 1,078 ms | 688 ms | 1,181 ms |

- 한 번 잰 값이고 반복 측정은 하지 않았습니다. 스레드 2가 18% 느린 것이 실제 차이인지는 모릅니다.
- 가장 긴 호출은 1.95초였고 4초를 넘긴 호출은 없습니다.

### 표 읽는 법과 그 밖의 값

- **"탐지기와 함께":** 잰 호출마다, 같은 프로세스의 다른 스레드에서 규칙 탐지기 넷이 20KB 도구 출력을 검사하기 시작한 직후에 검증기를 불렀습니다(PR #19의 방식).
- **ONNX 스레드 기본:** onnxruntime의 `SessionOptions`를 건드리지 않은 값입니다(`intra_op_num_threads` 0, onnxruntime이 고름).
- **불러오는 시간(import 포함):** 14~55초로 실행마다 크게 달랐습니다(디스크 캐시 상태에 따라). 백엔드 사이의 차이로 읽을 수 없습니다.
- **메모리(RSS, 측정 끝):** PyTorch 824MB, ONNX 1,167~1,169MB. ONNX 프로세스도 토크나이저와 softmax 때문에 torch를 import한 상태이고, 두 값 모두 규칙 탐지기를 함께 올린 뒤의 값입니다.

### 교차 측정: 스레드 기본 호출은 다음 호출도 느리게 한다

백엔드를 차례로 재면 순서의 영향을 받으므로, 세 백엔드를 한 프로세스에 올리고 같은 호출을 세 백엔드에 번갈아(순서를 돌려 가며) 60번씩 줬습니다. 호출 사이 0.5초, 전원 연결(80%).

| 백엔드 | 직전 호출이 PyTorch 또는 스레드 2일 때 p50 | 직전 호출이 스레드 기본일 때 p50 |
|---|---|---|
| PyTorch | 273 ms | 984 ms |
| ONNX fp32 (스레드 2) | 269 ms | 920 ms |
| ONNX fp32 (스레드 기본) | 810~903 ms | 해당 없음 |

- **스레드 기본 호출 바로 다음(0.5초 뒤)에 부른 호출은 어느 백엔드든 3.5배쯤 느렸습니다.** 원인은 확인하지 않았습니다.
- 그 영향을 받지 않은 호출끼리 비교하면 PyTorch 273ms, 스레드 2 269ms로 같습니다(같은 호출 20개, 비율 중앙값 1.00). 반복 측정과 같은 결론입니다.
- 이 영향 때문에 교차 측정의 백엔드별 전체 p50(PyTorch 420ms, 스레드 2 820ms)은 비교에 쓸 수 없습니다. 배터리에서 한 같은 교차 측정(PyTorch 506ms, 스레드 기본 918ms, 스레드 2 554ms)도 같은 영향을 받았을 것이고, 그때는 순서별 값을 남기지 않아 다시 계산하지 못했습니다.
- 호출 시간의 99%가 모델 forward입니다(세 백엔드 모두 98.6~99.4%). 후보 레코드 만들기와 토큰화는 1% 안팎이라, 그쪽을 줄여서 얻을 것은 없습니다.

## 한계

- **측정값이 흔들립니다.** 같은 백엔드가 30분 사이에 470ms에서 343ms로 달라졌습니다. 충전 중 발열, 다른 앱, 전원 구성표("균형 조정") 가운데 무엇 때문인지는 가리지 않았습니다. 2배 차이는 믿을 수 있고, 10~30% 차이는 믿을 수 없습니다.
- **왜 스레드 기본이 느리고 다음 호출까지 느리게 하는지는 확인하지 않았습니다.** 이 CPU는 P코어 4개와 E코어 4개라서 스레드 배치가 관련 있어 보이지만 추정입니다. 스레드 1·4, 쉬는 시간 없는 연속 호출, 그래프 최적화 설정은 재지 않았습니다.
- **기계 한 대, 번들 하나, 합성 글의 결과입니다.** 실제 트래픽의 후보 수 분포와 글 길이는 다를 수 있습니다.
- **양자화(int8)는 재지 않았습니다.** 요청 범위가 fp32였습니다.
- 정확도는 비교하지 않았습니다(위 참고).

## 기계 사양

| | |
|---|---|
| 기종 | 노트북, 시스템 모델 83HM |
| CPU | Intel Core Ultra 7 258V, 8코어 8스레드 |
| 메모리 | 31.5GB |
| OS | Windows 11 Home (10.0.26200) |
| 전원 | 배터리(40% → 34%)와 전원 연결(충전 중 49% → 80%) 두 상태, 절전 모드 아님, 전원 구성표 "균형 조정" |
| Python | 3.14.0 |
| torch | 2.15.0+cpu (스레드 8) |
| onnxruntime | 1.31.1 (CPUExecutionProvider) |
| transformers / numpy | 4.57.6 / 2.5.4 |
| onnx (내보내기용) | 1.23.2 |
| gitleaks | 8.30.1 |
| 모델 저장소 소스 | origin/main `ce4ccd3`의 `src` |

## 다시 재는 방법

```bash
# 준비: 검증기 런타임과 내보내기에 필요한 패키지를 저장소 밖 폴더에 설치 (.venv는 그대로)
python -m pip install --target .runtime/verifier-bench/pylib onnx onnxscript scikit-learn
export PYTHONPATH=$PWD/.runtime/verifier-bench/pylib
export PG_VERIFIER_BUNDLE=<검증기 번들 폴더>
# gitleaks가 PATH에 있어야 합니다.

python tests/performance/verifier_bench.py model-src     # 모델 저장소 origin/main의 src를 .runtime에 풀기
python tests/performance/verifier_bench.py export        # fp32 ONNX
python tests/performance/verifier_bench.py candidates    # 검증기 호출 받아 적기
python tests/performance/verifier_bench.py identity
python tests/performance/verifier_bench.py latency       # 약 30분
python tests/performance/verifier_bench.py repeat        # 약 6분: PyTorch와 스레드 2를 번갈아 두 번씩
python tests/performance/verifier_bench.py paired        # 약 5분: 교차 측정
python tests/performance/verifier_bench.py report
```

- `pip --target`이 numpy를 함께 깔면 그 폴더의 numpy는 지워서 `.venv`의 numpy를 쓰게 했습니다.
- 내보낸 모델, 받아 적은 호출, 결과 JSON은 `.runtime/verifier-bench`에 남고 git에 들어가지 않습니다. 결과에 전원 상태가 함께 기록됩니다.
- `latency`는 백엔드를 차례로 재므로 30분 사이의 변동을 그대로 받습니다. 백엔드끼리 비교할 때는 `repeat`의 값을 함께 보십시오.
