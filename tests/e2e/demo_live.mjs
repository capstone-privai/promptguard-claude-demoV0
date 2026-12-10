// E2E for the demo's live session (src/demo-ui): `promptguard run` in sample-protected-project with the demo hooks
// attached, the demo server beside it and a fake Anthropic API that plays the model and records what the model was
// sent. For every event it compares the placeholders the demo screen shows with the ones the model saw.
//   node tests/e2e/demo_live.mjs [--rules-only] [--guard-off | --guard-on] [--guard-notice] [--no-hooks] [--no-key-filter] [--save-first-request] [--via cmd|sh] [--port 8787] [--open-wait SECONDS] [--keep SECONDS]
// --save-first-request writes the first request the model server got to the output folder (git-ignored), to count its strings.
// --no-key-filter turns PG_DETECTOR_PLACEHOLDER_KEY_FILTER off (the start scripts turn it on), to see the session without it.
// --guard-off runs the session with the demo's Final Guard switch off (PG_DEMO_FINAL_GUARD=off): the settings file points
// Claude Code at the model server itself, the Guard must then see no request, and the screen must say it is off. Through
// a start script (--via) off is the script's default, so there --guard-on turns the Guard back on.
// --open-wait holds the session back so a browser can open the page first; --keep leaves the server up afterwards.
// Needs Claude Code 2.1.291 (PG_CLAUDE_BINARY or `claude` on PATH). Synthetic values only; nothing here prints one.
import { spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import { createRequire } from 'node:module'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const { buildSettings } = require(path.join(ROOT, 'src/demo-ui/live-hook/settings.cjs'))
const PYTHON = process.env.PROMPTGUARD_PYTHON || path.join(ROOT, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python')
const PROJECT = path.join(ROOT, 'sample-protected-project')
const MODEL = 'claude-sonnet-4-5-20250929'
const PROMPT = 'DB 연결이 실패하는 원인을 찾아줘. .env, config/database.json, logs/app.log를 확인해줘'
const FILES = [['toolu_env', '.env'], ['toolu_db', 'config/database.json'], ['toolu_log', 'logs/app.log']]
const PLACEHOLDER = /\[[A-Z0-9_]+_\d+(?:_PART)?\]/g
const ML = { PG_DETECTOR_ENABLE: 'ml-span', PG_ML_CHECKPOINT: 'models/span-traj-combined-v6-mmbert-base', PG_DETECTOR_CANDIDATE_POLICY: 'verifier', PG_VERIFIER_BUNDLE: 'models/verifier-traj-combined-v6-mmbert-small' }

const args = process.argv.slice(2)
const option = (name, fallback) => { const at = args.indexOf(name); return at >= 0 ? args[at + 1] : fallback }
const RULES_ONLY = args.includes('--rules-only')
// --no-hooks runs the same session without the demo hooks, to tell what the hooks change (nothing, if they are right).
const NO_HOOKS = args.includes('--no-hooks')
// --via cmd|sh starts everything through start-demo.cmd / start-demo.sh instead, the way a presenter does. The script
// owns the demo server then (on Windows in a window of its own, which this test closes afterwards).
const VIA = option('--via', '')
const GUARD_OFF = VIA ? !args.includes('--guard-on') : args.includes('--guard-off')
// --guard-notice: the screen says that the Guard is off (PG_DEMO_GUARD_OFF_NOTICE=on). Without it the screen is silent
// about the switch and draws no verdict box; the API says "off" either way.
const NOTICE = GUARD_OFF && args.includes('--guard-notice')
const OUT = path.join(ROOT, '.runtime', 'e2e-demo-live', (RULES_ONLY ? 'rules-only' : 'ml-verifier') + (VIA ? `-via-${VIA}` : '') + (GUARD_OFF ? '-guard-off' : ''))
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

const freePort = () => new Promise((resolve, reject) => {
  const probe = net.createServer()
  probe.once('error', reject)
  probe.listen(0, '127.0.0.1', () => { const { port } = probe.address(); probe.close(() => resolve(port)) })
})
async function waitOk(url, seconds) {
  for (let i = 0; i < seconds * 5; i++) {
    try { if ((await fetch(url)).ok) return } catch { /* not up yet */ }
    await sleep(200)
  }
  throw new Error(`not ready: ${url}`)
}

function sse(res, blocks, stop) {
  res.writeHead(200, { 'content-type': 'text/event-stream' })
  const w = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
  w('message_start', { type: 'message_start', message: { id: 'm', type: 'message', role: 'assistant', content: [], model: MODEL, stop_reason: null, stop_sequence: null, usage: { input_tokens: 10, output_tokens: 1 } } })
  blocks.forEach((b, index) => {
    if (b.type === 'text') {
      w('content_block_start', { type: 'content_block_start', index, content_block: { type: 'text', text: '' } })
      w('content_block_delta', { type: 'content_block_delta', index, delta: { type: 'text_delta', text: b.text } })
    } else {
      w('content_block_start', { type: 'content_block_start', index, content_block: { type: 'tool_use', id: b.id, name: b.name, input: {} } })
      w('content_block_delta', { type: 'content_block_delta', index, delta: { type: 'input_json_delta', partial_json: JSON.stringify(b.input) } })
    }
    w('content_block_stop', { type: 'content_block_stop', index })
  })
  w('message_delta', { type: 'message_delta', delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 5 } })
  w('message_stop', { type: 'message_stop' })
  res.end()
}

// The model: reads the three files one at a time, then answers.
function startProvider() {
  const requests = []
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = raw ? JSON.parse(raw) : null
      requests.push({ url: req.url, raw, at: Date.now() })
      if (!req.url.startsWith('/v1/messages') || req.url.includes('count_tokens')) {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ input_tokens: Math.ceil(raw.length / 4), data: [] }))
      }
      if (!body.stream) {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ id: 'm', type: 'message', role: 'assistant', model: body.model, content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn', stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 } }))
      }
      const seen = JSON.stringify(body.messages)
      const next = (body.tools || []).length ? FILES.find(([id]) => !seen.includes(id)) : null
      return next ? sse(res, [{ type: 'tool_use', id: next[0], name: 'Read', input: { file_path: path.join(PROJECT, next[1]) } }], 'tool_use')
        : sse(res, [{ type: 'text', text: 'Finished.' }], 'end_turn')
    })
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({ server, requests, url: `http://127.0.0.1:${server.address().port}` })))
}

const marks = text => String(text).match(PLACEHOLDER) || []
const blockText = content => typeof content === 'string' ? content : (content || []).map(part => part.text || (part.type === 'tool_result' ? blockText(part.content) : '')).join('\n')

// What the model was sent, from the last request that carries every tool result.
function modelView(requests) {
  const calls = requests.filter(q => q.url.startsWith('/v1/messages') && !q.url.includes('count_tokens')).map(q => JSON.parse(q.raw)).filter(body => (body.tools || []).length)
  const last = calls.at(-1)
  const view = { prompt: null, tools: {}, calls: calls.length }
  if (!last) return view
  for (const message of last.messages) {
    if (message.role !== 'user') continue
    const parts = Array.isArray(message.content) ? message.content : [{ type: 'text', text: message.content }]
    for (const part of parts) {
      if (part.type === 'tool_result') view.tools[part.tool_use_id] = blockText(part.content)
      // The prompt is the user text that still carries the file names; Claude Code adds its own reminder blocks around it.
      else if (part.type === 'text' && view.prompt === null && part.text.includes('config/database.json') && !part.text.includes('<system-reminder>')) view.prompt = part.text
    }
  }
  return view
}

// The screen's side, read while the session runs: start-demo.sh may stop its server the moment the session ends.
function watchScreen(url) {
  const seen = { status: null, listed: null, explained: new Map() }
  let busy = false
  const poll = async () => {
    if (busy) return
    busy = true
    try {
      if (!seen.status) seen.status = await (await fetch(`${url}/api/status`)).json()
      const listed = await (await fetch(`${url}/api/live/events?after=0`)).json()
      if (listed.ok) seen.listed = listed
      for (const event of listed.events || []) {
        if (event.ready && !seen.explained.has(event.id)) seen.explained.set(event.id, await (await fetch(`${url}/api/live/explain?id=${event.id}`)).json())
      }
    } catch { /* not up yet, or already gone */ }
    busy = false
  }
  const timer = setInterval(poll, 250)
  return { seen, poll, stop: () => clearInterval(timer) }
}

// Closes the server window start-demo.cmd opened: only the processes whose command line names this server and port.
function closeServerWindow(port) {
  const filter = `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*demo-ui\\server.py*--port ${port}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`
  return new Promise(resolve => spawn('powershell.exe', ['-NoProfile', '-Command', filter], { stdio: 'ignore' }).on('close', resolve))
}

function runLauncher(env, dir) {
  return new Promise(resolve => {
    const claudeArgs = ['-p', PROMPT, '--output-format', 'json', '--model', MODEL]
    const mode = RULES_ONLY ? ['--rules-only'] : []
    const child = VIA === 'cmd' ? spawn('cmd.exe', ['/d', '/c', path.join(ROOT, 'start-demo.cmd'), ...mode, ...claudeArgs], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] })
      : VIA === 'sh' ? spawn('bash', [path.join(ROOT, 'start-demo.sh'), ...mode, ...claudeArgs], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] })
      : spawn(process.execPath, [path.join(ROOT, 'src/launcher/cli.cjs'), 'run', '--', '-p', PROMPT, ...(NO_HOOKS ? [] : ['--settings', path.join(dir, 'hook-settings.json')]), '--output-format', 'json', '--model', MODEL],
      { cwd: PROJECT, env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    child.stdout.on('data', d => { stdout += d })
    child.stderr.on('data', () => {})
    // 'exit', not 'close': the server window start-demo.cmd opens inherits these pipes and outlives the script.
    if (VIA) child.on('exit', code => setTimeout(() => resolve({ code, stdout }), 500))
    else child.on('close', code => resolve({ code, stdout }))
  })
}

fs.rmSync(OUT, { recursive: true, force: true })
fs.mkdirSync(OUT, { recursive: true })
const port = Number(option('--port', 0)) || await freePort()
const demoUrl = `http://127.0.0.1:${port}`
const token = crypto.randomBytes(24).toString('hex')
// The start scripts turn the placeholder-key filter on for the demo server and both session detectors; so does this.
const KEY_FILTER = { PG_DETECTOR_PLACEHOLDER_KEY_FILTER: args.includes('--no-key-filter') ? 'off' : 'on' }
const detectorEnv = { ...(RULES_ONLY ? {} : ML), ...KEY_FILTER }
const base = { ...process.env }
for (const key of ['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_CODE_SESSION_ID', ...Object.keys(ML)]) delete base[key]

const started = Date.now()
const demo = VIA ? null : spawn(PYTHON, [path.join(ROOT, 'src/demo-ui/server.py'), '--port', String(port), '--no-browser', ...(RULES_ONLY ? ['--rules-only'] : [])],
  { cwd: ROOT, env: { ...base, ...detectorEnv, PG_DEMO_TOKEN: token, PG_DEMO_FINAL_GUARD: GUARD_OFF ? 'off' : 'on', PG_DEMO_GUARD_OFF_NOTICE: NOTICE ? 'on' : 'off', PG_AUDIT_PATH: path.join(OUT, 'audit'), PYTHONIOENCODING: 'utf-8' }, stdio: 'ignore' })
const provider = await startProvider()
const watch = VIA ? watchScreen(demoUrl) : null
const describe = status => `live=${status.live}, final_guard=${status.final_guard}, policy=${status.candidate_policy}, verifier=${status.verifier ? 'on' : 'off'}, modules=${status.modules.filter(m => m.status === 'active').map(m => m.name).join(',')}`
let failed = false
try {
  if (!VIA) {
    await waitOk(`${demoUrl}/api/status`, 240)
    console.log(`demo server ready in ${((Date.now() - started) / 1000).toFixed(1)} s: ${describe(await (await fetch(`${demoUrl}/api/status`)).json())}`)
    fs.writeFileSync(path.join(OUT, 'hook-settings.json'), JSON.stringify(buildSettings({ url: demoUrl, send: path.join(ROOT, 'src/demo-ui/live-hook/send.cjs'), ...(GUARD_OFF ? { apiUrl: provider.url } : {}) }), null, 2))
    const openWait = Number(option('--open-wait', 0))
    if (openWait) { console.log(`open ${demoUrl}/ now; the session starts in ${openWait} s`); await sleep(openWait * 1000) }
  }

  const [guardPort, modPort, guardDetectorPort] = [await freePort(), await freePort(), await freePort()]
  const sessionStart = Date.now()
  // Through the start script, the script itself sets the detector, the token and the hooks; this only picks the port.
  const result = await runLauncher({
    ...base, ...KEY_FILTER, PG_DEMO_FINAL_GUARD: GUARD_OFF ? 'off' : 'on', PG_DEMO_GUARD_OFF_NOTICE: NOTICE ? 'on' : 'off', ...(VIA ? { PG_DEMO_PORT: String(port), PG_DEMO_NO_BROWSER: '1', PG_DEMO_NO_WINDOW: '1' } : { ...detectorEnv, PG_DEMO_URL: demoUrl, PG_DEMO_TOKEN: token }),
    PG_UPSTREAM_BASE_URL: provider.url, PG_RUNTIME_DIR: path.join(OUT, 'runtime'), PG_AUDIT_PATH: path.join(OUT, 'audit'),
    PG_GUARD_PORT: String(guardPort), PG_MOD_DETECTOR_PORT: String(modPort), PG_GUARD_DETECTOR_PORT: String(guardDetectorPort),
    CLAUDE_CONFIG_DIR: path.join(OUT, 'cfg'), ANTHROPIC_API_KEY: 'sk-ant-e2e-dummy', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1',
  }, OUT)
  const sessionSeconds = (Date.now() - sessionStart) / 1000
  if (watch) { await watch.poll(); watch.stop(); console.log(`start-demo.${VIA}: demo server ${watch.seen.status ? describe(watch.seen.status) : 'never answered'} (the time below includes starting it)`) }
  // --output-format json prints one object on the last line; its nested objects also start with {"type", so the
  // whole line is parsed, not the text from the last such mark.
  const answer = (() => { try { return JSON.parse(result.stdout.trim().split(/\r?\n/).filter(line => line.startsWith('{')).at(-1)).result } catch { return null } })()
  console.log(`session${NO_HOOKS ? ' (no demo hooks)' : ''}: exit ${result.code}, ${sessionSeconds.toFixed(1)} s, answer ${answer === 'Finished.' ? 'as planned' : 'not as planned'}`)
  // The Final Guard's own record of each request (raw-free): what it let through and what it stopped.
  const guardFile = path.join(OUT, 'audit', 'guard-audit.jsonl')
  const guard = fs.existsSync(guardFile) ? fs.readFileSync(guardFile, 'utf8').trim().split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line)).filter(row => row.endpoint === '/v1/messages') : []
  const guardBlocks = guard.filter(row => row.decision !== 'allow')
  console.log(`final guard: ${guard.length} request(s), ${guardBlocks.length} blocked${guardBlocks.length ? ` (${guardBlocks.map(row => `${row.reason}: ${row.finding_types.join(',')}`).join('; ')})` : ''}; files the model got: ${Object.keys(modelView(provider.requests).tools).length} of ${FILES.length}`)

  console.log(`final guard scan per request: ${guard.map(row => `${Math.round(row.scan_latency_ms)} ms`).join(', ') || 'none'} (first request ${guard.length ? Math.round(guard[0].body_size / 1024) : 0} KB)`)
  if (args.includes('--save-first-request')) {
    const first = provider.requests.find(q => q.url.startsWith('/v1/messages') && !q.url.includes('count_tokens'))
    if (first) { fs.writeFileSync(path.join(OUT, 'first-request.json'), first.raw); console.log(`first request saved: ${Math.round(Buffer.byteLength(first.raw) / 1024)} KB`) }
  }
  // The screen's side: the events the server holds and its explanation of each.
  if (NO_HOOKS) throw new Error('done')
  const listed = watch ? (watch.seen.listed || { events: [] }) : await (await fetch(`${demoUrl}/api/live/events?after=0`)).json()
  const screenStatus = watch ? (watch.seen.status || {}) : await (await fetch(`${demoUrl}/api/status`)).json()
  const model = modelView(provider.requests)
  const everything = provider.requests.map(q => q.raw).join('\n')
  const rows = []
  // The screen's "실제 판정" per event (the server reads it from the audit file) against the audit rows themselves:
  // in this session every event is followed by one request, so the n-th event belongs to the n-th row.
  const screenGuards = listed.guards || {}
  for (const event of listed.events) {
    const explained = watch ? (watch.seen.explained.get(event.id) || {}) : await (await fetch(`${demoUrl}/api/live/explain?id=${event.id}`)).json()
    const shown = (explained.placeholders || []).map(row => row.placeholder)
    const file = FILES.find(([, name]) => event.title === `Read(${name})`)
    const sent = event.kind === 'prompt' ? model.prompt : file ? model.tools[file[0]] : undefined
    const seen = sent === undefined || sent === null ? null : marks(sent)
    // Raw values of this event that reached the model anyway (checked in memory, never printed).
    const leaked = (explained.placeholders || []).filter(row => everything.includes(event.text.slice(row.start, row.end))).length
    const screenBlocked = explained.ok === true && (!explained.scan.ok || !explained.final_guard?.ok || explained.final_guard.remaining > 0)
    const blocked = sent !== undefined && sent !== null && sent.includes('PROMPTGUARD_BLOCKED')
    const guardReal = guard[rows.length]?.decision ?? null
    const guardScreen = screenGuards[event.id]?.decision ?? null
    rows.push({ id: event.id, kind: event.kind, title: event.title, chars: event.text.length, shown, seen, same: seen !== null && JSON.stringify(shown) === JSON.stringify(seen),
      remasked: (explained.placeholders || []).filter(row => row.remask).length, screen_blocked: screenBlocked, guard_real: guardReal, guard_screen: guardScreen, leaked, blocked, scan_ms: explained.timing?.scan_ms ?? null, ready_ms: explained.timing?.ready_ms ?? null, ok: explained.ok === true && explained.scan?.ok === true })
  }
  for (const row of rows) {
    console.log(`#${row.id} ${row.kind} ${row.title} (${row.chars} chars): ${row.seen === null ? 'NOT SENT TO THE MODEL' : row.same ? 'SAME' : 'DIFFERENT'}; scan ${row.scan_ms} ms, ready ${row.ready_ms} ms after arrival${row.remasked ? `, ${row.remasked} from the vault` : ''}${row.leaked ? `, ${row.leaked} VALUE(S) REACHED THE MODEL` : ''}${row.blocked ? ', BLOCKED for the model' : ''}${row.screen_blocked ? ', the screen says the Final Guard stops it' : ''}`)
    console.log(`   final guard: ${GUARD_OFF ? `off; the server says ${listed.final_guard === 'off' ? 'off' : 'NOT OFF'}, the notice on the screen is ${listed.final_guard_notice ? 'shown' : 'hidden'}` : `the screen says ${row.guard_screen || 'no request yet'}, the audit row says ${row.guard_real || 'no request'}`}; this text scanned again alone: ${row.screen_blocked ? 'block' : 'allow'}`)
    console.log(`   screen: ${row.shown.join(' ') || '(none)'}`)
    console.log(`   model : ${row.seen === null ? '(the request with this result never reached the model)' : row.seen.join(' ') || '(none)'}`)
  }
  // A request the Final Guard stops never reaches the model, so the file read just before it has no model side.
  const reached = rows.filter(r => r.seen !== null)
  const expected = 1 + FILES.length
  const checks = {
    'session ended normally, or the Final Guard stopped it': (result.code === 0 && answer === 'Finished.') || guardBlocks.length > 0,
    [`every step of the session arrived as an event (${rows.length} of at most ${expected})`]: rows.filter(r => r.kind === 'prompt').length === 1 && rows.length >= 1 + Object.keys(model.tools).length && (guardBlocks.length > 0 || rows.length === expected),
    'events are in session order': rows.map(r => r.title).join('|') === ['프롬프트', ...FILES.map(([, name]) => `Read(${name})`)].slice(0, rows.length).join('|'),
    'every event was scanned': rows.every(r => r.ok),
    [`the screen shows the placeholders the model saw, event by event (${reached.filter(r => r.same).length} of ${reached.length})`]: reached.length > 0 && reached.every(r => r.same),
    ...(GUARD_OFF ? {
      [`the Final Guard saw none of the session's requests (${guard.length} audit rows, ${model.calls} model calls)`]: guard.length === 0 && model.calls > 0,
      'the server says the Final Guard is off and gives the screen no verdict': screenStatus.final_guard === 'off' && listed.final_guard === 'off' && listed.guard_audit === false && Object.keys(screenGuards).length === 0,
      [`the notice on the screen is ${NOTICE ? 'shown' : 'hidden'}, as asked`]: screenStatus.final_guard_notice === NOTICE && listed.final_guard_notice === NOTICE,
    } : {
      [`the screen's real Final Guard verdict equals the audit row for every event (${rows.filter(r => r.guard_screen === r.guard_real).length} of ${rows.length})`]: listed.guard_audit === true && rows.every(r => r.guard_screen === r.guard_real),
      'the screen says the Final Guard is on': screenStatus.final_guard === 'on' && listed.final_guard === 'on',
    }),
    'the model saw placeholders and none of the masked values': rows.some(r => r.shown.length) && rows.every(r => r.leaked === 0 && !r.blocked),
    // start-demo.sh without a window stops its server with the session, so the end may be missing from the last look.
    'the session connected and ended': listed.epoch >= 1 && (listed.connected === false || VIA === 'sh'),
  }
  for (const [name, pass] of Object.entries(checks)) { console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}`); if (!pass) failed = true }
  fs.writeFileSync(path.join(OUT, 'result.json'), JSON.stringify({ mode: RULES_ONLY ? 'rules-only' : 'ml-verifier', session_seconds: sessionSeconds, model_calls: model.calls, rows: rows.map(({ shown, seen, ...rest }) => ({ ...rest, shown, seen })), checks }, null, 2))
  const keep = Number(option('--keep', 0))
  if (keep) { console.log(`keeping ${demoUrl}/ up for ${keep} s`); await sleep(keep * 1000) }
} catch (error) {
  if (error.message !== 'done') throw error
} finally {
  provider.server.close()
  if (watch) watch.stop()
  if (demo) demo.kill()
  else if (process.platform === 'win32') await closeServerWindow(port)
}
process.exitCode = failed ? 1 : 0
