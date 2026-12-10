/* Mosaic-Credential(PromptGuard) 데모 화면.
 * server.py가 떠 있으면 실제 pgdetector 결과(/api/explain)로, 아니면 core.js의 시뮬레이션으로 같은 순서도를 그려요.
 */
var state = { text: SAMPLES[0].text, sel: null, play: null, sample: 0, mlTh: 0.72, vTh: 0.5, live: null, model: null, seq: 0, ev: null };

function esc(v) {
  return String(v).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function $(id) { return document.getElementById(id); }
function overlaps(a, b) { return a.start < b.end && b.start < a.end; }
function uniq(list) { return list.filter(function (x, i) { return list.indexOf(x) === i; }); }
function phType(p) { var m = /^\[([A-Z0-9_]+)_\d+\]$/.exec(p || ''); return m ? m[1] : null; }

var LABEL = { 'credsweeper': 'CredSweeper', 'gitleaks': 'gitleaks', 'promptguard-rules': '자체 규칙', 'shell-aware': 'shell-aware', 'ml-span': 'ml_span-mmbert-base' };
// 데모에서 쓰는 ML 모듈은 ml-span(mmBERT-base 번들) 하나라 다른 ML 어댑터는 칸을 만들지 않아요.
var SHOWN_ML = ['ml-span'];
var FILTER_KO = { html_fragment: 'HTML 조각', css_value: 'CSS 값', template: '템플릿·변수', code_fragment: '코드 조각', dummy_value: '더미 값', placeholder_key: '자리표시자를 키로 읽음' };
function S(kind, badge, sub, bk) { return { kind: kind, badge: badge, sub: sub, bk: bk }; }
function shortReason(r) { return /not found|missing|not installed/i.test(r || '') ? '설치 안 됨 · 건너뜀' : (r || '건너뜀'); }
// Final Guard가 요청을 막은 이유(감사 기록의 코드)를 화면 말로. 모르는 코드는 그대로 보여요.
var GUARD_REASON_KO = { DETECTOR_FINDINGS: '남은 값 발견', DETECTOR_TIMEOUT: '탐지기 시간 초과', DETECTOR_UNAVAILABLE: '탐지기 응답 없음', DETECTOR_ERROR: '탐지기 오류' };
function guardReason(G) {
  var types = G.finding_types && G.finding_types.length ? ' · ' + G.finding_types.join(', ') + ' ' + G.finding_count + '개' : '';
  return (GUARD_REASON_KO[G.reason] || G.reason || '차단') + types + (G.requests > 1 ? ' · 요청 ' + G.requests + '개 중 ' + G.blocked + '개' : '');
}

/* ---------- 실제 탐지기 결과 → 순서도 모델 ----------
 * G: 세션 이벤트일 때만. Final Guard의 실제 판정(/api/live/events의 guards), 아직 요청 전이면 { wait: true },
 *    시연 설정으로 Final Guard를 끈 세션이면 { off: true }. */
function liveModel(text, R, G) {
  var st = R.status, scan = R.scan, policy = st.candidate_policy, ver = st.verifier;
  var mods = [];
  st.modules.forEach(function (m) {
    if (m.family === 'ml' && SHOWN_ML.indexOf(m.name) < 0) return;
    mods.push({ key: m.name, label: LABEL[m.name] || m.name, name: m.name, family: m.family, status: m.status, reason: m.reason });
  });

  var blocked = !scan.ok || !!(R.final_guard && (!R.final_guard.ok || R.final_guard.remaining > 0));
  var phs = R.placeholders || [];
  function modState(m, span) {
    if (m.status === 'disabled') return S('off', '꺼짐', m.reason);
    if (m.status === 'skipped') return S('off', '건너뜀', shortReason(m.reason));
    var rb = R.raw[m.name] || { findings: [] };
    if (rb.error) return S('drop', '오류', rb.error + ' · 요청 차단');
    var hits = rb.findings.filter(function (f) { return overlaps(f, span); });
    var kept = hits.filter(function (f) { return !f.filtered; });
    if (kept.length) {
      var score = kept.filter(function (f) { return f.score != null; })[0];
      return S('hit', '걸림', uniq(kept.map(function (f) { return f.rule_id; })).join(', ') + (score ? ' · ' + (+score.score).toFixed(2) : ''));
    }
    if (hits.length) return S('filt', '필터 제외', uniq(hits.map(function (f) { return FILTER_KO[f.filtered] || f.filtered; })).join(', '));
    return S('miss', '안 걸림', '맞는 규칙 없음');
  }

  var items = [];
  (scan.candidates || []).forEach(function (c, i) {
    var span = { start: c.start, end: c.end };
    var ph = phs.filter(function (p) { return overlaps(p, span); })[0];
    // found: 탐지기가 이번에 가리기로 한 값. again: 탐지기는 그냥 뒀지만 세션 금고에 있어서 다시 가린 값(세션 이벤트에서만).
    var found = !!ph && !ph.remask, again = !!ph && !!ph.remask;
    var it = { id: 'c' + i, start: c.start, end: c.end, type: (ph && phType(ph.placeholder)) || c.type, value: text.slice(c.start, c.end), ph: ph ? ph.placeholder : null, again: again, mods: {} };
    mods.forEach(function (m) { it.mods[m.key] = modState(m, span); });
    var hitN = mods.filter(function (m) { return it.mods[m.key].kind === 'hit'; }).length;
    if (policy === 'union') {
      it.filter = S('pass', 'union', hitN + '개 모듈이 걸림 · 하나만 걸려도 후보');
      it.route = 'direct';
      it.direct = S('hit', '바로 가림', 'union 정책: 강약 구분 없이 가림');
    } else if (policy === 'verifier') {
      it.filter = S('pass', '합집합', hitN + '개 모듈이 걸림 → 강약 판정');
      if (c.strength === 'strong') {
        it.route = 'direct';
        it.direct = S('hit', '바로 가림', c.legacy_protected ? '다수결 통과 · Verifier 없이' : '강한 규칙 · Verifier 없이');
      } else {
        it.route = 'verify';
        it.amb = S('pass', 'Verifier로', '약한 근거만 있음', 'amber');
      }
    } else {
      it.filter = found ? S('pass', '투표 통과', st.required_votes + '표 이상') : S('keep', '투표 미달', st.required_votes + '표 필요');
      it.route = found ? 'direct' : 'drop'; it.dropLabel = '투표 미달 → 원문 유지';
      it.direct = S('hit', '가림', 'majority 투표 통과');
    }
    if (policy === 'verifier' && ver) {
      if (it.route === 'verify') {
        var sc = c.verifier_score;
        it.ver = sc == null ? S('hit', '실패 → 가림', 'Verifier 오류 시 fail-closed')
          : (found ? S('hit', '비밀값 ' + sc.toFixed(2), '기준 ' + ver.threshold.toFixed(2) + ' 이상 → 가림') : S('keep', '아님 ' + sc.toFixed(2), '기준 ' + ver.threshold.toFixed(2) + ' 미만' + (again ? ' · 세션 금고가 다시 가림' : ' → 원문 유지')));
      } else it.ver = S('off', '안 거침', '애매한 후보만 여기로');
    } else it.ver = S('off', '꺼짐', 'candidate_policy=' + policy);
    if (it.route !== 'direct') it.direct = S('off', '해당 없음', '강한 후보만 이 길로');
    if (!it.amb) it.amb = S('off', '해당 없음', '애매한 후보만 이 길로');
    items.push(it);
  });

  // 이번엔 후보가 아니지만 세션 금고에 있어서 다시 가린 값(세션 이벤트에서만 나와요).
  phs.forEach(function (p, i) {
    if (!p.remask || items.some(function (it) { return overlaps(it, p); })) return;
    var it = { id: 'r' + i, start: p.start, end: p.end, type: phType(p.placeholder) || 'CREDENTIAL', value: text.slice(p.start, p.end), ph: p.placeholder, again: true, only: true, mods: {} };
    mods.forEach(function (m) { it.mods[m.key] = modState(m, p); });
    it.filter = S('pass', '세션 금고', '이번엔 후보가 아니지만 금고에 있는 값');
    it.route = 'direct';
    it.direct = S('hit', '다시 가림', '앞에서 가린 값과 같은 값');
    it.ver = S('off', '안 거침', '금고가 바로 가림');
    it.amb = S('off', '해당 없음', '애매한 후보만 이 길로');
    items.push(it);
  });

  // 어댑터가 찾았지만 필터가 전부 지운 구간: 후보가 되지 못하고 원문 그대로 나가요.
  var dropped = [];
  Object.keys(R.raw).forEach(function (name) {
    (R.raw[name].findings || []).forEach(function (f) {
      if (!f.filtered || items.some(function (it) { return overlaps(it, f); })) return;
      var g = dropped.filter(function (d) { return overlaps(d, f); })[0];
      if (g) { g.start = Math.min(g.start, f.start); g.end = Math.max(g.end, f.end); } else dropped.push({ start: f.start, end: f.end, type: f.type });
    });
  });
  dropped.forEach(function (d, i) {
    var it = { id: 'd' + i, start: d.start, end: d.end, type: d.type, value: text.slice(d.start, d.end), ph: null, mods: {} };
    mods.forEach(function (m) { it.mods[m.key] = modState(m, d); });
    var why = uniq(mods.map(function (m) { return it.mods[m.key]; }).filter(function (s) { return s.kind === 'filt'; }).map(function (s) { return s.sub; }));
    it.filter = S('drop', '제외', why.join(', ') + '(으)로 보고 뺌');
    it.route = 'drop'; it.dropLabel = '필터 → 원문 유지';
    it.ver = policy === 'verifier' && ver ? S('off', '안 거침', '후보에서 빠짐') : S('off', '꺼짐', 'candidate_policy=' + policy);
    it.direct = S('off', '해당 없음', '강한 후보만 이 길로');
    it.amb = S('off', '해당 없음', '애매한 후보만 이 길로');
    items.push(it);
  });
  items.sort(function (a, b) { return a.start - b.start; });

  // fg: 이 글만 가린 뒤 다시 검사한 결과(화면이 계산). real: 세션의 Final Guard가 실제 요청에 내린 판정(감사 기록).
  // 실제 판정은 요청 전체에 대한 것이라 둘이 다를 수 있어요. 실제 판정이 있으면 차단 여부는 그걸 따라요.
  var fg = !scan.ok ? S('drop', '차단', '탐지 오류: ' + (scan.errors || []).join(', '))
    : R.final_guard && R.final_guard.remaining > 0 ? S('drop', '차단', '가린 뒤에도 ' + R.final_guard.remaining + '개 남음')
    : S('pass', '통과', '남은 값 0');
  var real = null, pending = false;
  if (G) {
    pending = !!G.wait;
    // Final Guard를 끈 세션: 판정이 없어요. 표시를 켰으면 "꺼짐"으로 적고 막힌 것으로 치지 않아요.
    // 표시를 숨겼으면 G가 아예 없어서 판정 칸을 그리지 않아요(통과나 차단을 지어내지 않아요).
    real = G.off ? S('off', '꺼짐', '시연 설정으로 Final Guard를 껐어요')
      : G.wait ? S('off', '요청 전', '이 이벤트 뒤에 나간 요청이 아직 없어요')
      : G.decision === 'block' ? S('drop', '차단', guardReason(G))
      : S('pass', '통과', G.requests > 1 ? '요청 ' + G.requests + '개 모두 통과' : '요청이 모델 서버로 갔어요');
    if (G.off) blocked = false;
    else if (!G.wait) blocked = G.decision === 'block';
  }
  var declined = Object.keys(scan.filtered || {}).map(function (k) { return (FILTER_KO[k] || k) + ' ' + scan.filtered[k] + '개'; });
  var activeN = mods.filter(function (m) { return m.status === 'active'; }).length;
  return {
    mode: 'live', mods: mods, items: items, fg: fg, real: real, pending: pending, realBlocked: !!real && !pending && blocked, blocked: blocked, policy: policy, declined: declined,
    statusLine: '실제 탐지기 연결됨 · candidate_policy=' + policy + ' · 탐지 모듈 ' + activeN + '/' + mods.length + ' · Verifier ' + (ver ? 'on' : 'off') + ' · ' + R.elapsed_ms + 'ms'
  };
}

/* ---------- 시뮬레이션(core.js) → 같은 모델 ---------- */
function simModel(text) {
  var R = analyze(text, state.mlTh, state.vTh), vTh = state.vTh;
  var mods = [
    { key: 'credsweeper', label: 'CredSweeper', family: 'rule' }, { key: 'gitleaks', label: 'gitleaks', family: 'rule' },
    { key: 'own', label: '자체 규칙', family: 'rule' }, { key: 'ml', label: 'ml_span-mmbert-base', family: 'ml' }];
  var items = R.items.map(function (it) {
    var o = { id: it.id, start: it.s, end: it.e, type: it.type, value: it.value, ph: it.ph, mods: {} };
    [['credsweeper', 'CredSweeper'], ['gitleaks', 'gitleaks'], ['own', '자체 규칙']].forEach(function (p) {
      var r = it.det.filter(function (d) { return d.indexOf(p[1] + ' · ') === 0; }).map(function (d) { return d.split(' · ')[1]; });
      o.mods[p[0]] = r.length ? S('hit', '걸림', r.join(', ')) : S('miss', '안 걸림', '맞는 규칙 없음');
    });
    o.mods.ml = it.inML ? (it.mlHit ? S('hit', '걸림', 'span ' + it.ml.toFixed(2)) : S('miss', '안 걸림', 'span ' + it.ml.toFixed(2) + ' < ' + state.mlTh.toFixed(2))) : S('off', '안 보냄', '단서 줄 범위 밖');
    if (it.filtered) { o.filter = S('drop', '제외', it.filtered + '(으)로 보고 뺌'); o.route = 'drop'; o.dropLabel = '제외 → 원문 유지'; }
    else { o.filter = S('pass', '합집합', '걸린 모듈을 모아 강약 판정'); o.route = it.strong ? 'direct' : 'verify'; }
    o.amb = o.route === 'verify' ? S('pass', 'Verifier로', '규칙만 걸림', 'amber') : S('off', '해당 없음', '애매한 후보만 이 길로');
    o.ver = o.route === 'verify' ? (it.act === 'MASK' ? S('hit', '비밀값 ' + it.vs.toFixed(2), 'P ≥ ' + vTh.toFixed(2) + ' → 가림') : S('keep', '아님 ' + it.vs.toFixed(2), 'P < ' + vTh.toFixed(2) + ' → 원문 유지')) : S('off', '안 거침', '애매한 후보만 여기로');
    o.direct = o.route === 'direct' ? S('hit', '바로 가림', it.strongWhyShort) : S('off', '해당 없음', '강한 후보만 이 길로');
    return o;
  });
  return { mode: 'sim', mods: mods, items: items, fg: S('pass', '통과', '오류 검사'), blocked: false, policy: 'verifier',
    statusLine: '시뮬레이션 모드 · server.py를 실행하면 실제 탐지기로 바뀌어요' };
}

/* ---------- 순서도 그리기 ---------- */
var KIND = { hit: ['#FBE3D3', '#C2410C', '#7C2D12', 'solid'], pass: ['#FFFFFF', '#15171A', '#15171A', 'solid'], miss: ['#F4F5F7', '#6B7280', '#374151', 'solid'],
  off: ['#FFFFFF', '#C7CBD1', '#6B7280', 'dashed'], drop: ['#FDE2E2', '#B91C1C', '#7F1D1D', 'solid'], keep: ['#EEF0F3', '#4B5563', '#1F2937', 'solid'], filt: ['#FEF3C7', '#B45309', '#78350F', 'solid'] };
var BADGE = { hit: ['#C2410C', '#FFFFFF'], pass: ['#15171A', '#FFFFFF'], miss: ['#E5E7EB', '#374151'], off: ['#F4F5F7', '#4B5563'], drop: ['#B91C1C', '#FFFFFF'], keep: ['#4B5563', '#FFFFFF'], filt: ['#B45309', '#FFFFFF'], amber: ['#FEF3C7', '#854D0E'] };

function nodeHTML(x, y, w, h, title, s, opt) {
  opt = opt || {};
  var k = opt.colors || KIND[s.kind] || KIND.pass, b = opt.colors ? [opt.colors[2], '#FFFFFF'] : (BADGE[s.bk || s.kind] || BADGE.pass);
  var badge = '<span style="font-size:11px;font-weight:500;padding:1px 7px;border-radius:999px;white-space:nowrap;background:' + b[0] + ';color:' + b[1] + '">' + esc(s.badge) + '</span>';
  var head = opt.compact ? '<div style="display:flex;justify-content:space-between;gap:6px;align-items:center"><b style="font-size:' + (title.length > 14 ? 11.5 : 13) + 'px;white-space:nowrap">' + esc(title) + '</b>' + badge + '</div>'
    : '<b style="font-size:' + (opt.small ? 12 : 13) + 'px;line-height:1.3;word-break:keep-all' + (opt.oneLine ? ';white-space:nowrap' : '') + '">' + esc(title) + '</b><span>' + badge + '</span>';
  return '<div class="fs node" data-step="' + (opt.step == null ? 99 : opt.step) + '" style="position:absolute;left:' + x + 'px;top:' + (y - h / 2) + 'px;width:' + w + 'px;height:' + h + 'px;box-sizing:border-box;border-radius:10px;padding:8px 10px;display:flex;flex-direction:column;gap:4px;overflow:hidden;background:' + k[0] + ';border:1.5px ' + k[3] + ' ' + k[1] + ';color:' + k[2] + '">' +
    head + '<span style="font-size:12px;line-height:1.3;' + (opt.mono ? "font-family:'JetBrains Mono',monospace;" : '') + 'word-break:break-all">' + esc(s.sub) + '</span></div>';
}
function edge(x1, y1, x2, y2, on, red, step) {
  var mx = (x1 + x2) / 2, col = on ? (red ? '#B91C1C' : '#15171A') : '#C7CBD1';
  return '<path class="fs" data-step="' + (step == null ? 99 : step) + '" d="M' + x1 + ' ' + y1 + ' C' + mx + ' ' + y1 + ' ' + mx + ' ' + y2 + ' ' + (x2 - 2) + ' ' + y2 + '" fill="none" stroke-width="2" stroke="' + col + '"' + (on ? '' : ' stroke-dasharray="5 4"') + ' marker-end="url(#' + (on ? (red ? 'pgArrDrop' : 'pgArrOn') : 'pgArrOff') + ')"></path>';
}

/* 순서도 HTML과 단계별 설명. 이 값이 지나간 칸과 선에는 0부터 차례로 단계 번호(data-step)를 붙이고,
   지나가지 않은 칸과 선은 99를 붙여 재생이 끝난 뒤에 한꺼번에 보여줘요. */
function flowHTML(M, it) {
  // 순서도: 원래 내용 → 탐지 모듈 → 후보 거르기 → (강한 후보 → 가림) / (애매한 후보 → Verifier) → 내보낼 내용 → Final Guard → 모델 서버
  // Final Guard는 테두리 안에 칸이 하나(이 글만 다시 검사한 결과) 또는 둘(세션이면 그 위에 실제 판정)이에요. FP는 테두리 여백.
  var W = { orig: 84, mod: 200, filt: 120, cand: 114, ver: 184, res: 112, fg: 132, model: 86 }, G = 20, FP = 6;
  var X = { orig: 0 }; X.mod = X.orig + W.orig + G; X.filt = X.mod + W.mod + G; X.cand = X.filt + W.filt + G;
  X.ver = X.cand + W.cand + G; X.res = X.ver + W.ver + G; X.fg = X.res + W.res + 20 + FP; X.model = X.fg + W.fg + FP + 20;
  var WIDTH = X.model + W.model;
  var rules = M.mods.filter(function (m) { return m.family === 'rule'; }), mls = M.mods.filter(function (m) { return m.family === 'ml'; });
  var STEP = 70, BOX = 60, LAB = 26;
  var rTop = 0, rH = LAB + rules.length * STEP + 6, mTop = rH + 14, mH = LAB + Math.max(1, mls.length) * STEP + 6, H = Math.max(mTop + mH, 340);
  var mid = H / 2, ay = H * 0.26, sy = H * 0.74;
  var verify = it.route === 'verify', direct = it.route === 'direct', drop = it.route === 'drop';
  var OFF = 99, cap = [], h = '', p = '';

  // 0. 원래 내용
  cap.push('원래 내용이 탐지기로 들어가요');
  h += nodeHTML(X.orig, mid, W.orig, 96, '원래 내용', S('pass', '입력', '후보 ' + M.items.length + '개 중 이 값'), { step: 0 });

  // 1. 탐지 모듈, 2. 걸린 모듈 → 후보 거르기
  [[rTop, rH, '규칙 기반 detector', '전체를 받음'], [mTop, mH, 'ML 기반 detector', '단서 구간']].forEach(function (g) {
    h += '<div class="fs" data-step="1" style="position:absolute;left:' + (X.mod - 6) + 'px;top:' + g[0] + 'px;width:' + (W.mod + 12) + 'px;height:' + g[1] + 'px;border:1.5px solid #D5D8DE;background:#F7F8FA;border-radius:12px"></div>';
    h += '<div class="fs" data-step="1" style="position:absolute;left:' + (X.mod + 4) + 'px;top:' + (g[0] + 5) + 'px;width:' + (W.mod - 8) + 'px;display:flex;justify-content:space-between;font-size:12px"><b>' + g[2] + '</b><span style="color:#5B6270">' + g[3] + '</span></div>';
  });
  var hits = [], misses = [];
  [[rules, rTop], [mls, mTop]].forEach(function (g) {
    g[0].forEach(function (m, i) {
      var y = g[1] + LAB + i * STEP + STEP / 2, s = it.mods[m.key], ran = s.kind !== 'off';
      if (s.kind === 'hit') hits.push(m.label); else if (ran) misses.push(m.label);
      h += nodeHTML(X.mod, y, W.mod, BOX, m.label, s, { compact: true, step: ran ? 1 : OFF });
      p += edge(X.orig + W.orig, mid, X.mod, y, ran, false, ran ? 1 : OFF);
      p += edge(X.mod + W.mod, y, X.filt, mid, s.kind === 'hit', false, s.kind === 'hit' ? 2 : OFF);
    });
  });
  cap.push('탐지 모듈이 검사해요 · ' + (hits.length ? hits.join(', ') + ' 걸림' : '걸린 모듈 없음') + (misses.length ? ' · ' + misses.join(', ') + ' 안 걸림' : ''));
  cap.push('후보 거르기 · ' + it.filter.badge + ' · ' + it.filter.sub);
  h += nodeHTML(X.filt, mid, W.filt, 96, '후보 거르기', it.filter, { step: 2 });

  // 3. 강한 후보 / 애매한 후보 / 제외, 4. Verifier(애매한 후보일 때만)
  var k = 3;
  h += nodeHTML(X.cand, ay, W.cand, 96, '애매한 후보', it.amb, { step: verify ? k : OFF });
  h += nodeHTML(X.cand, sy, W.cand, 96, '강한 후보', it.direct, { step: direct ? k : OFF });
  h += '<div class="fs" data-step="' + (drop ? k : OFF) + '" style="position:absolute;left:' + (X.cand + (X.res - X.cand) / 2) + 'px;top:' + (mid - 11) + 'px;transform:translateX(-50%);font-size:11px;font-weight:500;padding:2px 8px;border-radius:999px;white-space:nowrap;' +
    (drop ? 'background:#FDE2E2;color:#7F1D1D;border:1px solid #B91C1C' : 'background:#FFFFFF;color:#6B7280;border:1px dashed #C7CBD1') + '">' + esc(it.dropLabel || '제외 → 원문 유지') + '</div>';
  p += edge(X.filt + W.filt, mid, X.cand, ay, verify, false, verify ? k : OFF);
  p += edge(X.filt + W.filt, mid, X.cand, sy, direct, false, direct ? k : OFF);
  p += '<path class="fs" data-step="' + (drop ? k : OFF) + '" d="M' + (X.filt + W.filt) + ' ' + mid + ' L' + (X.res - 2) + ' ' + mid + '" fill="none" stroke-width="2" stroke="' + (drop ? '#B91C1C' : '#C7CBD1') + '"' + (drop ? '' : ' stroke-dasharray="5 4"') + ' marker-end="url(#' + (drop ? 'pgArrDrop' : 'pgArrOff') + ')"></path>';
  cap.push(verify ? '애매한 후보예요 · ' + it.amb.sub + ' → Verifier로' : direct ? (it.only ? '세션 금고에 있는 값이에요 · ' : '강한 후보예요 · ') + it.direct.sub : (it.dropLabel || '제외 → 원문 유지'));
  if (verify) {
    k = 4;
    cap.push('Verifier (mmbert-small) 판정 · ' + it.ver.badge + ' · ' + it.ver.sub);
  }
  h += nodeHTML(X.ver, ay, W.ver, 96, 'Verifier (mmbert-small)', it.ver, { step: verify ? 4 : OFF, oneLine: true });
  p += edge(X.cand + W.cand, ay, X.ver, ay, verify, false, verify ? 4 : OFF);

  // 내보낼 내용 → Final Guard → 모델 서버
  var kr = k + 1, kf = k + 2, km = k + 3;
  p += edge(X.ver + W.ver, ay, X.res, mid, verify, false, verify ? kr : OFF);
  p += edge(X.cand + W.cand, sy, X.res, mid, direct, false, direct ? kr : OFF);
  var m = META[it.type] || { bg: '#EEF0F3', fg: '#3F4652' };
  h += it.ph ? nodeHTML(X.res, mid, W.res, 96, '내보낼 내용', S('pass', '가림', it.ph), { colors: [m.bg, m.fg, m.fg, 'solid'], mono: true, step: kr })
    : nodeHTML(X.res, mid, W.res, 96, '내보낼 내용', S('keep', '원문 유지', preview(it.value)), { mono: true, step: kr });
  cap.push(it.ph ? '내보낼 내용 · 값 자리를 ' + it.ph + ' 로 바꿔요' : '내보낼 내용 · 원문 그대로 둬요');
  // Final Guard 테두리: 세션 이벤트면 실제 판정(감사 기록)을 위에, 이 글만 다시 검사한 결과를 아래에 둬요.
  var FGH = 108, cards = M.real ? 2 : 1, frameH = LAB + cards * FGH + (cards - 1) * 10 + 8, fTop = mid - frameH / 2, fy = fTop + LAB + FGH / 2;
  h += '<div class="fs" data-step="' + kf + '" style="position:absolute;left:' + (X.fg - FP) + 'px;top:' + fTop + 'px;width:' + (W.fg + 2 * FP) + 'px;height:' + frameH + 'px;border:1.5px solid #D5D8DE;background:#F7F8FA;border-radius:12px"></div>';
  h += '<div class="fs" data-step="' + kf + '" style="position:absolute;left:' + (X.fg + 4) + 'px;top:' + (fTop + 5) + 'px;font-size:12px"><b>Final Guard</b></div>';
  if (M.real) { h += nodeHTML(X.fg, fy, W.fg, FGH, '실제 판정', M.real, { step: kf, small: true }); fy += FGH + 10; }
  h += nodeHTML(X.fg, fy, W.fg, FGH, '이 글만 다시 검사한 결과', M.fg, { step: kf, small: true });
  p += edge(X.res + W.res, mid, X.fg - FP, mid, true, false, kf);
  cap.push(M.real ? 'Final Guard · 실제 판정 ' + M.real.badge + ' · ' + M.real.sub + ' (이 글만 다시 검사한 결과: ' + M.fg.badge + ')' : 'Final Guard · 이 글만 다시 검사한 결과 ' + M.fg.badge + ' · ' + M.fg.sub);
  var sent = M.blocked ? S('off', '안 보냄', '요청이 막혔어요') : M.pending ? S('off', '요청 전', '아직 요청이 나가지 않았어요') : S('pass', '도착', it.ph ? it.ph + '만 봄' : '원문 그대로');
  h += nodeHTML(X.model, mid, W.model, 96, '모델 서버', sent, { step: km });
  p += edge(X.fg + W.fg + FP, mid, X.model, mid, !M.blocked && !M.pending, false, km);
  cap.push(M.blocked ? '모델 서버 · 요청이 막혀서 보내지 않아요' : M.pending ? '모델 서버 · 아직 요청이 나가지 않았어요' : '모델 서버 · ' + (it.ph ? it.ph + '만 받아요' : '원문 그대로 받아요'));

  return { last: km, captions: cap,
    html: '<div class="flow" data-w="' + WIDTH + '" data-h="' + H + '" style="position:relative;width:' + WIDTH + 'px;height:' + H + 'px"><svg width="' + WIDTH + '" height="' + H + '" style="position:absolute;inset:0" aria-hidden="true">' + p + '</svg>' + h + '</div>' };
}

/* 순서도를 칸의 폭에 맞춰 줄여요(넓으면 원래 크기). 좁은 창에서 가로로 잘리거나 가로 스크롤이 생기지 않게요. */
function fitFlow() {
  var box = document.querySelector('#process .scroll'), flow = box && box.querySelector('.flow');
  if (!flow) return;
  var w = +flow.getAttribute('data-w'), h = +flow.getAttribute('data-h'), room = box.clientWidth - 8;
  var s = room > 0 ? Math.min(1, room / w) : 1;
  flow.style.transformOrigin = '0 0';
  flow.style.transform = s < 1 ? 'scale(' + s + ')' : '';
  box.style.height = Math.ceil(h * s) + 8 + 'px';
  box.setAttribute('data-scale', s.toFixed(3));
}

/* 순서도를 한 단계씩 보여줘요. 끝나면 지나가지 않은 길과 요약, 돌아올 때, 바뀐 줄까지 전부 보여줘요. */
var anim = null;
function stopAnim() { if (anim) { clearTimeout(anim); anim = null; } }
function showUpTo(P, k, current) {
  Array.prototype.forEach.call(P.querySelectorAll('.fs'), function (el) {
    var st = +el.getAttribute('data-step');
    el.classList.toggle('show', st <= k);
    el.classList.toggle('cur', st === current);
  });
}
function playFlow(P, F) {
  stopAnim();
  var cap = $('stepCap'), k = 0;
  function tick() {
    if (k <= F.last) {
      showUpTo(P, k, k);
      cap.textContent = (k + 1) + '/' + (F.last + 1) + ' · ' + F.captions[k];
      cap.className = 'stepcap playing';
      k++; anim = setTimeout(tick, 2000);
    } else {
      showUpTo(P, 99, -1);
      cap.textContent = '전체 과정 · 진한 선이 이 값이 지나간 길이고, 점선은 지나가지 않은 길이에요';
      cap.className = 'stepcap';
      anim = null;
    }
  }
  tick();
}

function summaryOf(M, it) {
  var hit = [], miss = [], off = [], filt = [];
  M.mods.forEach(function (m) { var s = it.mods[m.key]; (s.kind === 'hit' ? hit : s.kind === 'filt' ? filt : s.kind === 'off' ? off : miss).push(m.label); });
  var a = (hit.length ? hit.join(' · ') + '에 걸렸고' : '최종적으로 걸린 모듈은 없고') + (miss.length ? ' ' + miss.join(' · ') + '에는 안 걸렸어요.' : '.');
  if (filt.length) a += ' ' + filt.join(' · ') + '이(가) 찾았지만 필터가 지웠어요.';
  if (off.length) a += ' (' + off.join(' · ') + '은(는) 꺼져 있거나 건너뛰었어요.)';
  var b = it.route === 'drop' ? ' → ' + (it.dropLabel || '원문 유지') + '.'
    : it.route === 'verify' ? ' → 애매한 후보라 Verifier로 갔고 ' + (it.ph && !it.again ? '비밀값으로 판정해 가렸어요: ' + it.ph : '비밀값이 아니라고 봐서 원문 그대로 나가요.')
    : it.only ? ' → 탐지기는 이번에 못 찾았지만, 앞에서 이미 가린 값이라 세션 금고가 같은 placeholder로 다시 가렸어요: ' + it.ph
    : M.policy === 'union' ? ' → union 정책이라 바로 가렸어요: ' + it.ph : ' → 강한 후보라 Verifier 없이 바로 가렸어요: ' + it.ph;
  if (it.again && !it.only) b += ' 다만 앞에서 이미 가린 값이라 세션 금고가 ' + it.ph + '(으)로 다시 가려서, 모델에는 placeholder로 나가요.';
  return a + b;
}

/* ---------- 화면 ---------- */
function render() {
  var M = state.model, t = state.text;
  if (!M) return;
  $('mode').textContent = M.statusLine;
  $('mode').className = 'mode ' + M.mode;
  $('thr').style.display = M.mode === 'sim' ? '' : 'none';
  $('charCount').textContent = t.length.toLocaleString() + '자';
  $('samples').innerHTML = SAMPLES.map(function (s, i) {
    return '<button type="button" class="chip' + (state.sample === i ? ' on' : '') + '" data-sample="' + i + '">' + esc(s.label) + '</button>';
  }).join('') + '<button type="button" class="chip custom' + (state.sample === 'custom' ? ' on' : '') + '" data-sample="custom">직접 입력</button>';
  var cur = state.ev != null ? evById(state.ev) : null;
  $('srcTitle').textContent = cur ? cur.title : '';
  if (M.wait) {
    // 세션 이벤트의 검사가 아직 안 끝났어요. 가리기 전 글을 '나가는 텍스트' 칸에 보여주지 않아요.
    stopAnim();
    $('masked').innerHTML = '<span class="muted" style="font-family:\'Noto Sans KR\',sans-serif">' + esc(M.wait) + '</span>';
    $('verdict').textContent = ''; $('verdict').style.background = 'transparent'; $('summary').textContent = ''; $('legend').innerHTML = ''; $('selHead').innerHTML = '';
    $('process').innerHTML = '<p class="empty">' + esc(M.wait) + '</p>';
    return;
  }
  var items = M.items;
  var sel = items.filter(function (x) { return x.id === state.sel; })[0] || items.filter(function (x) { return x.ph; })[0] || items[0] || null;
  var out = '', pos = 0;
  items.forEach(function (it) {
    if (it.start < pos) return;
    out += esc(t.slice(pos, it.start));
    var on = sel && sel.id === it.id, m = META[it.type] || { bg: '#EEF0F3', fg: '#3F4652' };
    out += it.ph
      ? '<button type="button" class="ph" data-id="' + it.id + '" aria-label="' + esc(it.ph) + ' 마스킹 과정 보기" style="background:' + m.bg + ';color:' + m.fg + ';border-color:' + (on ? m.fg : 'transparent') + '">' + esc(it.ph) + '</button>'
      : '<button type="button" class="keep' + (on ? ' on' : '') + '" data-id="' + it.id + '" aria-label="원문 유지 후보 판정 과정 보기">' + esc(it.value) + '</button>';
    pos = it.end;
  });
  out += esc(t.slice(pos));
  if (!t) out = '<span class="muted" style="font-family:\'Noto Sans KR\',sans-serif">왼쪽 원문 칸에 입력하면 LLM으로 나갈 텍스트가 여기에 나와요.</span>';
  // 세션 이벤트: 실제 판정을 텍스트 위에 한 줄로도 보여요(후보가 없어 순서도가 안 그려지는 글에서도 보이게).
  var top = M.realBlocked ? '<div class="blocked" id="realVerdict">Final Guard 실제 판정: 차단 · ' + esc(M.real.sub) + '. 이 글이 실린 요청 전체에 대한 판정이에요.</div>'
    : M.real ? '<div class="realv" id="realVerdict">Final Guard 실제 판정: ' + esc(M.real.badge) + ' · ' + esc(M.real.sub) + '</div>'
    : M.blocked ? '<div class="blocked">이 글만 다시 검사하면 Final Guard에서 막혀요. 아래 순서도에서 이유를 확인하세요.</div>' : '';
  $('masked').innerHTML = top + out;
  var nM = items.filter(function (i) { return i.ph; }).length, nK = items.length - nM;
  var v = M.blocked ? ['차단', '#FDE2E2', '#991B1B'] : nM ? ['가린 뒤 전송', '#E0ECFF', '#1E40AF'] : ['그대로 전송', '#DCF3E3', '#166534'];
  $('verdict').textContent = v[0]; $('verdict').style.background = v[1]; $('verdict').style.color = v[2];
  $('summary').textContent = '후보 ' + items.length + ' · 가림 ' + nM + ' · 원문 유지 ' + nK;
  var types = {}; items.forEach(function (i) { if (i.ph) types[i.type] = (types[i.type] || 0) + 1; });
  $('legend').innerHTML = Object.keys(types).map(function (k) {
    var m = META[k] || { bg: '#EEF0F3', fg: '#3F4652' };
    return '<span class="pill" style="background:' + m.bg + ';color:' + m.fg + '">' + k + ' ' + types[k] + '</span>';
  }).join('') + (nK ? '<span class="pill" style="background:#EEF0F3;color:#3F4652">원문 유지 ' + nK + '</span>' : '');

  var P = $('process');
  if (!sel) { stopAnim(); P.innerHTML = '<p class="empty">' + (t ? '탐지된 후보가 없어요. 비밀번호, API 키, 접속 URL 같은 값을 넣어보세요.' : '원문을 입력하면 가려진 값마다 처리 과정을 여기에서 볼 수 있어요.') + '</p>'; $('selHead').innerHTML = ''; return; }
  var sm = sel.ph ? (META[sel.type] || { bg: '#EEF0F3', fg: '#3F4652' }) : { bg: '#EEF0F3', fg: '#3F4652' };
  $('selHead').innerHTML = '<span class="mono" style="font-size:12px;font-weight:500;padding:3px 8px;border-radius:6px;background:' + sm.bg + ';color:' + sm.fg + '">' + esc(sel.ph || '원문 유지') + '</span><span>←</span><span class="mono" style="color:#15171A">' + esc(preview(sel.value)) + '</span>';
  var F = flowHTML(M, sel);
  var h = '<div class="playbar"><span id="stepCap" class="stepcap"></span><button type="button" id="replay" class="chip">▶ 과정 다시 보기</button></div>' +
    '<div class="scroll">' + F.html + '</div><div class="fs after" data-step="99"><p class="sumtext">' + esc(summaryOf(M, sel)) + '</p>';
  if (sel.ph && !M.blocked) {
    var cmd = sel.type === 'PASSWORD' ? 'mysql -u app -p' + sel.ph : 'curl -H "Authorization: Bearer ' + sel.ph + '" …';
    h += '<div class="back"><span class="backlabel">돌아올 때</span><span class="bnode mono">tool_input · ' + esc(cmd) + '</span><span class="barr">→</span>' +
      '<span class="bnode">Vault에서 ' + esc(sel.ph) + ' 실제 값 꺼냄</span><span class="barr">→</span><span class="bnode">명령 원복 · 실제 값으로 실행</span><span class="barr">→</span>' +
      '<span class="bnode">tool_output → 원래 내용으로 다시 탐지</span></div>';
    var ls = t.lastIndexOf('\n', sel.start - 1) + 1, le = t.indexOf('\n', sel.end); if (le < 0) le = t.length;
    var a = Math.max(ls, sel.start - 44), b = Math.min(le, sel.end + 36);
    var pre = (a > ls ? '…' : '') + t.slice(a, sel.start), post = t.slice(sel.end, b) + (b < le ? '…' : '');
    h += '<div class="diff mono"><span class="minus">- ' + esc(pre + sel.value + post) + '</span><span class="plus">+ ' + esc(pre + sel.ph + post) + '</span></div>';
  }
  if (M.declined && M.declined.length) h += '<p class="muted" style="margin:0">이번 입력에서 어댑터·필터가 후보로 올리기 전에 거른 값: ' + esc(M.declined.join(', ')) + ' (값은 기록하지 않고 개수만 받아요)</p>';
  h += '<div class="legend2"><span><i class="ln"></i>이 값이 지나간 길</span><span><i class="ln dash"></i>안 지나간 길</span><span><i class="sq hit"></i>걸림 · 결정한 단계</span><span><i class="sq filt"></i>찾았지만 필터가 지움</span><span><i class="sq off"></i>꺼짐 · 거치지 않음</span></div></div>';
  stopAnim();
  P.innerHTML = h;
  fitFlow();
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (state.play === sel.id && !reduce) { state.play = null; playFlow(P, F); }
  else {
    state.play = null; showUpTo(P, 99, -1);
    $('stepCap').textContent = '전체 과정 · placeholder를 누르면 처음부터 한 단계씩 보여줘요';
  }
  $('replay').addEventListener('click', function () { state.play = sel.id; state.sel = sel.id; render(); });
}

function recompute() {
  var text = state.text, seq = ++state.seq;
  if (state.ev != null) {
    // 세션 이벤트: 서버가 세션 순서대로 검사해 둔 결과를 써요(번호가 이벤트를 넘어 이어져요).
    var e = evById(state.ev), line = state.model && !state.model.wait ? state.model.statusLine : '실제 탐지기 연결됨';
    // 감사 기록을 읽을 수 있을 때만 실제 판정 칸이 생겨요(live.audit). 아직 요청 전이면 { wait: true }.
    if (e && e.R && e.R.ok) state.model = liveModel(text, e.R, live.guardOff ? (live.guardNotice ? { off: true } : null) : live.audit ? (e.g || { wait: true }) : null);
    else state.model = { mode: 'live', statusLine: line, wait: e && e.R ? '이 이벤트는 검사하지 못했어요 (' + e.R.error + ')' : '검사 중이에요. 끝나면 가려진 텍스트가 여기에 나와요.' };
    render(); return;
  }
  if (!state.live) { state.model = simModel(text); render(); return; }
  fetch('/api/explain', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ text: text }) })
    .then(function (r) { return r.json(); })
    .then(function (R) {
      if (seq !== state.seq) return;
      if (!R.ok) throw new Error(R.error || 'explain failed');
      state.model = liveModel(text, R); render();
    })
    .catch(function () {
      if (seq !== state.seq) return;
      state.live = null; state.model = simModel(text);
      state.model.statusLine = '서버 연결이 끊겨 시뮬레이션으로 바꿨어요 · server.py를 다시 실행하고 새로고침하세요';
      render();
    });
}

var timer = null;
// 원문을 고치거나 예시를 누르면 세션 이벤트 보기에서 나와요. 따라가기가 켜져 있으면 다음 이벤트가 다시 화면을 바꿔요.
function leaveEvent() { if (state.ev == null) return; state.ev = null; renderLive(); }
function schedule() { clearTimeout(timer); timer = setTimeout(recompute, state.live ? 200 : 0); }

/* ---------- 세션 연결 (데모 전용) ----------
 * start-demo로 띄운 시연 세션의 프롬프트와 도구 출력이 서버에 오면 목록에 올리고, "최신 따라가기"가 켜져 있으면
 * 바로 원문 칸에 띄워요. 검사는 서버가 받은 순서대로 해서 placeholder 번호가 세션처럼 이어져요. */
var live = { events: [], lastId: 0, epoch: null, follow: true, connected: null, busy: false, audit: false, guardOff: false, guardNotice: false };
window.pgLiveTimings = {};
// 이벤트 번호 → 화면이 보여 주는 Final Guard 실제 판정(확인용). 값은 없고 판정, 이유, 종류, 개수뿐이에요.
window.pgLiveGuards = {};
function evById(id) { return live.events.filter(function (e) { return e.id === id; })[0] || null; }
function two(n) { return (n < 10 ? '0' : '') + n; }
function clock(ms) { var d = new Date(ms); return two(d.getHours()) + ':' + two(d.getMinutes()) + ':' + two(d.getSeconds()); }
function fmtMs(ms) { return ms < 1000 ? Math.round(ms) + 'ms' : (ms / 1000).toFixed(1) + 's'; }
function renderLive() {
  $('liveState').textContent = live.connected ? '세션 연결됨' : '대기 중';
  $('liveState').className = 'mode' + (live.connected ? ' live' : '');
  var fresh = live.events.filter(function (e) { return !e.seen; }).length;
  $('liveNote').textContent = live.events.length ? '이벤트 ' + live.events.length + '개' + (fresh ? ' · 안 본 것 ' + fresh + '개' : '') : '';
  $('liveList').innerHTML = live.events.length ? live.events.map(function (e) {
    var res = !e.R ? '검사 중…' : !e.R.ok ? '검사 실패' : !e.R.scan.ok ? '검사 오류' : '가림 ' + (e.R.placeholders || []).length;
    if (live.audit) res += ' · Guard ' + (!e.g ? '요청 전' : e.g.decision === 'block' ? '차단' : '통과');
    var time = ' · 화면 ' + fmtMs(e.shownMs) + (e.doneMs != null ? ' · 검사 끝 ' + fmtMs(e.doneMs) : '');
    return '<button type="button" class="ev' + (state.ev === e.id ? ' on' : '') + '" data-ev="' + e.id + '"' + (state.ev === e.id ? ' aria-current="true"' : '') + '>' +
      (e.seen ? '' : '<i class="new" title="아직 안 본 이벤트"></i>') +
      '<span class="meta mono">' + clock(e.received_ms) + '</span><span class="kind' + (e.kind === 'prompt' ? '' : ' tool') + '">' + (e.kind === 'prompt' ? '프롬프트' : '도구 출력') + '</span>' +
      '<span class="t">' + esc(e.title) + '</span><span class="meta">' + e.text.length.toLocaleString() + '자 · ' + res + time + '</span></button>';
  }).join('') : '<p class="empty" style="padding:8px 0">시연 세션에서 프롬프트를 보내거나 도구가 실행되면 여기에 떠요.</p>';
}
function selectEvent(id) {
  var e = evById(id); if (!e) return;
  state.ev = id; state.text = e.text; state.sample = 'live'; state.sel = null; e.seen = true;
  $('src').value = e.text;
  clearTimeout(timer); recompute(); renderLive();
}
function loadResult(e) {
  fetch('/api/live/explain?id=' + e.id).then(function (r) { return r.json(); }).catch(function () { return { ok: false, error: 'DISCONNECTED' }; }).then(function (R) {
    if (evById(e.id) !== e) return; // 그 사이 새 세션이 시작됨
    e.R = R; if (R.event) e.title = R.event.title;
    e.doneMs = Date.now() - e.received_ms;
    window.pgLiveTimings[e.id] = { kind: e.kind, title: e.title, chars: e.text.length, shown_ms: e.shownMs, done_ms: e.doneMs, scan_ms: R.timing ? R.timing.scan_ms : null, ready_ms: R.timing ? R.timing.ready_ms : null };
    if (state.ev === e.id) recompute();
    renderLive();
  });
}
function pollLive() {
  if (live.busy) return;
  live.busy = true;
  fetch('/api/live/events?after=' + live.lastId).then(function (r) { return r.json(); }).then(function (B) {
    live.busy = false;
    if (!B.ok) return;
    var changed = live.connected !== B.connected;
    live.connected = B.connected;
    if (live.epoch !== null && B.epoch !== live.epoch) {
      // 새 세션: 지난 세션의 이벤트와 번호를 비워요. 화면에 떠 있던 글은 직접 입력으로 남겨요.
      live.events = []; window.pgLiveTimings = {}; window.pgLiveGuards = {}; changed = true;
      if (state.ev != null) { state.ev = null; state.sample = 'custom'; schedule(); }
    }
    live.epoch = B.epoch;
    B.events.forEach(function (e) {
      e.shownMs = Date.now() - e.received_ms; e.seen = false; e.R = null; e.doneMs = null;
      live.events.unshift(e); live.lastId = Math.max(live.lastId, e.id);
      loadResult(e);
    });
    if (live.events.length > 50) live.events.length = 50;
    // Final Guard의 실제 판정은 이벤트보다 늦게 정해져요. 매번 전부 받아 달라진 것만 반영해요.
    var guards = B.guards || {}, shownChanged = false;
    if (live.audit !== !!B.guard_audit) { live.audit = !!B.guard_audit; changed = true; shownChanged = state.ev != null; }
    if (live.guardOff !== (B.final_guard === 'off')) { live.guardOff = B.final_guard === 'off'; changed = true; shownChanged = state.ev != null; }
    if (live.guardNotice !== !!B.final_guard_notice) { live.guardNotice = !!B.final_guard_notice; changed = true; shownChanged = state.ev != null; }
    live.events.forEach(function (e) {
      var g = guards[e.id] || null;
      if (JSON.stringify(g) === JSON.stringify(e.g || null)) return;
      e.g = g; changed = true; window.pgLiveGuards[e.id] = g;
      if (state.ev === e.id) shownChanged = true;
    });
    if (B.events.length && live.follow) return selectEvent(live.events[0].id);
    if (shownChanged) recompute();
    if (changed || B.events.length) renderLive();
  }).catch(function () { live.busy = false; if (live.connected !== false) { live.connected = false; renderLive(); } });
}
function startLive() {
  $('liveCard').hidden = false;
  renderLive();
  $('follow').addEventListener('change', function () {
    live.follow = $('follow').checked;
    if (live.follow && live.events.length) selectEvent(live.events[0].id);
  });
  $('liveList').addEventListener('click', function (ev) {
    var b = ev.target.closest('[data-ev]'); if (!b) return;
    var id = +b.dataset.ev;
    // 지난 이벤트를 다시 보는 동안 새 이벤트가 화면을 바꾸지 않게 따라가기를 꺼요.
    if (live.follow && live.events[0] && live.events[0].id !== id) { live.follow = false; $('follow').checked = false; }
    selectEvent(id);
  });
  pollLive();
  setInterval(pollLive, 300);
}

document.addEventListener('DOMContentLoaded', function () {
  var src = $('src');
  // 창 크기가 바뀌거나 칸의 폭이 달라지면(글꼴이 늦게 뜨거나 스크롤 막대가 생길 때도) 순서도를 다시 맞춰요.
  window.addEventListener('resize', fitFlow);
  if (window.ResizeObserver) {
    var fitWidth = -1;
    new ResizeObserver(function () { var w = $('process').clientWidth; if (w !== fitWidth) { fitWidth = w; fitFlow(); } }).observe($('process'));
  }
  src.value = state.text;
  src.addEventListener('input', function () { state.text = src.value; state.sel = null; state.sample = 'custom'; leaveEvent(); schedule(); });
  $('samples').addEventListener('click', function (ev) {
    var b = ev.target.closest('[data-sample]'); if (!b) return;
    state.sel = null; leaveEvent();
    if (b.dataset.sample === 'custom') {
      // 직접 입력: 원문 칸을 비우고 바로 쓸 수 있게 커서를 넣어요.
      state.text = ''; state.sample = 'custom'; src.value = ''; schedule(); src.focus();
      return;
    }
    var i = +b.dataset.sample; state.text = SAMPLES[i].text; state.sample = i; src.value = state.text; schedule();
  });
  $('masked').addEventListener('click', function (ev) {
    var b = ev.target.closest('[data-id]'); if (!b) return;
    state.sel = b.dataset.id; state.play = b.dataset.id; render();
    $('processCard').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  [['mlTh', 'mlOut'], ['vTh', 'vOut']].forEach(function (p) {
    var el = $(p[0]);
    el.addEventListener('input', function () { state[p[0]] = +el.value; $(p[1]).textContent = (+el.value).toFixed(2); schedule(); });
  });
  var probe = location.protocol.indexOf('http') === 0 ? fetch('/api/status').then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }) : Promise.resolve(null);
  probe.then(function (st) {
    state.live = st && st.ok ? st : null;
    // 시연 설정으로 Final Guard를 끈 세션의 화면: 표시를 켰을 때(PG_DEMO_GUARD_OFF_NOTICE=on)만 맨 위에 그렇게 적어요.
    $('guardOff').hidden = !(st && st.ok && st.final_guard === 'off' && st.final_guard_notice);
    live.guardOff = !!(st && st.ok && st.final_guard === 'off');
    live.guardNotice = !!(st && st.ok && st.final_guard_notice);
    recompute();
    if (st && st.ok && st.live) startLive();
  });
});
