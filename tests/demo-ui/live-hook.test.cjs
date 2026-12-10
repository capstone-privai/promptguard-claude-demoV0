// The demo's sending hook (src/demo-ui/live-hook/send.cjs) and its settings file. Synthetic values only.
//   node --test tests/demo-ui/live-hook.test.cjs
'use strict'

const assert = require('node:assert/strict')
const { spawn } = require('node:child_process')
const fs = require('node:fs')
const http = require('node:http')
const net = require('node:net')
const os = require('node:os')
const path = require('node:path')
const test = require('node:test')

const ROOT = path.resolve(__dirname, '../..')
const SEND = path.join(ROOT, 'src/demo-ui/live-hook/send.cjs')
const { eventFrom, target, LIMIT_MS } = require(SEND)
const { buildSettings, SCAN_TOOL } = require(path.join(ROOT, 'src/demo-ui/live-hook/settings.cjs'))

const VALUE = 'SYNTHhookTok_3kQ8mZ2pL7xV9cRn'
const CWD = path.join(ROOT, 'sample-protected-project')
const post = (tool, toolInput, toolResponse) => ({ hook_event_name: 'PostToolUse', cwd: CWD, tool_name: tool, tool_input: toolInput, tool_response: toolResponse })

test('a Read becomes a tool_result event titled with the path inside the project', () => {
  const event = eventFrom(post('Read', { file_path: path.join(CWD, '.env') }, { type: 'text', file: { filePath: path.join(CWD, '.env'), content: `API_TOKEN=${VALUE}\n`, numLines: 1 } }))
  assert.deepEqual(event, { kind: 'tool_result', tool: 'Read', title: 'Read(.env)', text: `API_TOKEN=${VALUE}\n` })
  const nested = eventFrom(post('Read', { file_path: path.join(CWD, 'config', 'database.json') }, { type: 'text', file: { content: '{}' } }))
  assert.equal(nested.title, 'Read(config/database.json)')
  const outside = eventFrom(post('Read', { file_path: path.join(ROOT, 'README.md') }, { type: 'text', file: { content: 'x' } }))
  assert.equal(outside.title, 'Read(README.md)')
})

test('Bash sends stdout and stderr, Grep its content or file names', () => {
  const bash = eventFrom(post('Bash', { command: 'cat .env' }, { stdout: `A=${VALUE}`, stderr: 'warn', interrupted: false }))
  assert.deepEqual(bash, { kind: 'tool_result', tool: 'Bash', title: 'Bash(cat .env)', text: `A=${VALUE}\nwarn` })
  assert.equal(eventFrom(post('Bash', { command: 'true' }, { stdout: 'only', stderr: '' })).text, 'only')
  const grep = eventFrom(post('Grep', { pattern: 'TOKEN' }, { mode: 'content', content: `.env:1:A=${VALUE}`, filenames: [] }))
  assert.deepEqual(grep, { kind: 'tool_result', tool: 'Grep', title: 'Grep(TOKEN)', text: `.env:1:A=${VALUE}` })
  assert.equal(eventFrom(post('Grep', { pattern: 'x' }, { mode: 'files_with_matches', content: '', filenames: ['a.txt', 'b.txt'] })).text, 'a.txt\nb.txt')
})

test('a long command is cut in the title and an unknown tool sends its strings', () => {
  const long = eventFrom(post('Bash', { command: `echo ${'x'.repeat(200)}` }, { stdout: 'ok' }))
  assert.ok(long.title.length <= 70 && long.title.endsWith('…)'))
  const other = eventFrom(post('mcp__files__get', { id: 7 }, { parts: [{ text: 'one' }, { text: 'two' }], count: 2 }))
  assert.deepEqual(other, { kind: 'tool_result', tool: 'mcp__files__get', title: 'mcp__files__get', text: 'one\ntwo' })
  assert.equal(eventFrom(post('WebFetch', { url: 'https://example.test/a' }, 'plain text')).text, 'plain text')
})

test('nothing is sent for the detector call, an empty output, a masked prompt or an unknown event', () => {
  assert.equal(eventFrom(post(SCAN_TOOL, { items: [{ id: 0, source: 'user_prompt', text: VALUE }] }, { ok: true })), null)
  assert.equal(eventFrom(post('Bash', { command: 'true' }, { stdout: '', stderr: '' })), null)
  assert.equal(eventFrom({ hook_event_name: 'UserPromptSubmit', prompt: 'DB_PASSWORD=[PASSWORD_1]' }), null)
  assert.equal(eventFrom({ hook_event_name: 'Stop' }), null)
  assert.equal(eventFrom(null), null)
})

test('session start and end become session events without text', () => {
  assert.deepEqual(eventFrom({ hook_event_name: 'SessionStart', source: 'startup' }), { kind: 'session', state: 'start', detail: 'startup' })
  assert.deepEqual(eventFrom({ hook_event_name: 'SessionEnd', reason: 'other' }), { kind: 'session', state: 'end', detail: 'other' })
})

test('only a loopback demo server is a target', () => {
  assert.equal(target('http://127.0.0.1:8787').port, '8787')
  assert.equal(target('http://localhost:8787/').hostname, 'localhost')
  assert.equal(target('http://192.168.0.5:8787'), null)
  assert.equal(target('https://demo.example.test'), null)
  assert.equal(target(''), null)
  assert.equal(target(undefined), null)
  assert.equal(LIMIT_MS, 300)
})

test('the settings file names the script and the server, and never holds the token', () => {
  const settings = buildSettings({ url: 'http://127.0.0.1:8787', send: 'C:\\demo\\live-hook\\send.cjs' })
  const text = JSON.stringify(settings)
  const prompt = settings.hooks.PreToolUse[0]
  assert.equal(prompt.matcher, SCAN_TOOL)
  assert.deepEqual(prompt.hooks[0], { type: 'http', url: 'http://127.0.0.1:8787/api/live/hook', timeout: 0.3, headers: { 'X-PG-Demo-Token': '$PG_DEMO_TOKEN' }, allowedEnvVars: ['PG_DEMO_TOKEN'] })
  const tool = settings.hooks.PostToolUse[0]
  assert.ok(!new RegExp(`^(?:${tool.matcher})$`).test(SCAN_TOOL), 'the tool hook must not run for the detector call')
  assert.ok(new RegExp(`^(?:${tool.matcher})$`).test('Read') && new RegExp(`^(?:${tool.matcher})$`).test('Bash'))
  assert.equal(tool.hooks[0].command, 'node "C:/demo/live-hook/send.cjs"')
  assert.equal(settings.hooks.SessionStart[0].hooks[0].type, 'command')
  assert.equal(settings.hooks.SessionEnd[0].hooks[0].type, 'command')
  assert.ok(!/UserPromptSubmit/.test(text))
  assert.throws(() => buildSettings({ url: 'http://10.0.0.1:8787', send: 'x' }), /127\.0\.0\.1/)
})

// The script as Claude Code runs it: hook input on stdin, nothing on stdout or stderr, exit 0 whatever happens.
function runHook(input, env) {
  return new Promise(resolve => {
    const started = Date.now()
    const child = spawn(process.execPath, [SEND], { env: { ...process.env, PG_DEMO_URL: '', PG_DEMO_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.stderr.on('data', d => { out += d })
    child.on('close', code => resolve({ code, out, ms: Date.now() - started }))
    child.stdin.end(JSON.stringify(input))
  })
}
function receiver(answer) {
  const posts = []
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      posts.push({ url: req.url, method: req.method, token: req.headers['x-pg-demo-token'], type: req.headers['content-type'], body: Buffer.concat(chunks).toString('utf8') })
      answer(res)
    })
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({ server, posts, url: `http://127.0.0.1:${server.address().port}` })))
}
const READ = post('Read', { file_path: path.join(CWD, '.env') }, { type: 'text', file: { content: `API_TOKEN=${VALUE}\n` } })

test('the script posts the event with the token and prints nothing', async () => {
  const { server, posts, url } = await receiver(res => { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}') })
  try {
    const result = await runHook(READ, { PG_DEMO_URL: url, PG_DEMO_TOKEN: 'tok-synthetic-1' })
    assert.deepEqual({ code: result.code, out: result.out }, { code: 0, out: '' })
    assert.equal(posts.length, 1)
    assert.deepEqual({ url: posts[0].url, method: posts[0].method, token: posts[0].token }, { url: '/api/live/event', method: 'POST', token: 'tok-synthetic-1' })
    assert.deepEqual(JSON.parse(posts[0].body), { kind: 'tool_result', tool: 'Read', title: 'Read(.env)', text: `API_TOKEN=${VALUE}\n` })
  } finally { server.close() }
})

test('without a URL or a token the script sends nothing', async () => {
  const { server, posts, url } = await receiver(res => res.end('{}'))
  try {
    assert.equal((await runHook(READ, { PG_DEMO_URL: url })).code, 0)
    assert.equal((await runHook(READ, { PG_DEMO_TOKEN: 'tok-synthetic-1' })).code, 0)
    assert.equal(posts.length, 0)
  } finally { server.close() }
})

test('a server that is down or never answers does not hold the session', async () => {
  const closed = await new Promise(resolve => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)) }) })
  const down = await runHook(READ, { PG_DEMO_URL: `http://127.0.0.1:${closed}`, PG_DEMO_TOKEN: 't' })
  assert.deepEqual({ code: down.code, out: down.out }, { code: 0, out: '' })
  const { server, url } = await receiver(() => { /* never answers */ })
  try {
    const slow = await runHook(READ, { PG_DEMO_URL: url, PG_DEMO_TOKEN: 't' })
    assert.deepEqual({ code: slow.code, out: slow.out }, { code: 0, out: '' })
    // 300 ms for the request on top of starting node; well under the second a hung request would take.
    assert.ok(slow.ms < 300 + 1500, `took ${slow.ms} ms`)
  } finally { server.closeAllConnections?.(); server.close() }
})

test('input that is not JSON ends quietly', async () => {
  const result = await new Promise(resolve => {
    const child = spawn(process.execPath, [SEND], { env: { ...process.env, PG_DEMO_URL: 'http://127.0.0.1:9', PG_DEMO_TOKEN: 't' }, stdio: ['pipe', 'pipe', 'pipe'] })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.stderr.on('data', d => { out += d })
    child.on('close', code => resolve({ code, out }))
    child.stdin.end('not json')
  })
  assert.deepEqual(result, { code: 0, out: '' })
})

// The helpers the start scripts call.
function runSettings(args, env = {}) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [path.join(ROOT, 'src/demo-ui/live-hook/settings.cjs'), ...args], { env: { ...process.env, PG_UPSTREAM_BASE_URL: '', ...env }, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.on('close', code => resolve({ code, out }))
  })
}

// The demo's Final Guard switch: with it off, the settings file points Claude Code at the address the Guard itself
// would have forwarded to. The launcher is not changed; without the switch the file has no env at all.
test('the settings file leaves the Final Guard in the path unless it is told to turn it off', () => {
  const on = buildSettings({ url: 'http://127.0.0.1:8787', send: 'x' })
  assert.equal(on.env, undefined)
  const off = buildSettings({ url: 'http://127.0.0.1:8787', send: 'x', apiUrl: 'https://api.anthropic.com' })
  assert.deepEqual(off.env, { ANTHROPIC_BASE_URL: 'https://api.anthropic.com' })
  assert.deepEqual(off.hooks, on.hooks)
  for (const bad of ['ftp://api.example.test', 'https://user:pw@api.example.test', 'not a url']) {
    assert.throws(() => buildSettings({ url: 'http://127.0.0.1:8787', send: 'x', apiUrl: bad }), /upstream/)
  }
})

test('--final-guard off writes the upstream of the product config, or PG_UPSTREAM_BASE_URL; anything else writes none', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-guard-off-'))
  const file = name => path.join(dir, name)
  const written = name => JSON.parse(fs.readFileSync(file(name), 'utf8'))
  const base = ['--url', 'http://127.0.0.1:8787']
  assert.equal((await runSettings([...base, '--out', file('off.json'), '--final-guard', 'off'])).code, 0)
  assert.deepEqual(written('off.json').env, { ANTHROPIC_BASE_URL: require(path.join(ROOT, 'promptguard.config.json')).upstreamBaseUrl })
  assert.equal((await runSettings([...base, '--out', file('env.json'), '--final-guard', 'OFF'], { PG_UPSTREAM_BASE_URL: 'http://127.0.0.1:18555' })).code, 0)
  assert.deepEqual(written('env.json').env, { ANTHROPIC_BASE_URL: 'http://127.0.0.1:18555' })
  for (const [name, extra] of [['on.json', ['--final-guard', 'on']], ['none.json', []], ['other.json', ['--final-guard', '0']]]) {
    assert.equal((await runSettings([...base, '--out', file(name), ...extra])).code, 0)
    assert.equal(written(name).env, undefined, name)
  }
  assert.equal((await runSettings([...base, '--out', file('bad.json'), '--final-guard', 'off'], { PG_UPSTREAM_BASE_URL: 'ftp://api.example.test' })).code, 2)
  assert.equal(fs.existsSync(file('bad.json')), false)
})

test('--new-token prints a fresh random token each time', async () => {
  const [a, b] = [await runSettings(['--new-token']), await runSettings(['--new-token'])]
  assert.match(a.out, /^[0-9a-f]{48}$/)
  assert.match(b.out, /^[0-9a-f]{48}$/)
  assert.notEqual(a.out, b.out)
})

test('--wait ends with 0 once the demo server answers and 1 when it never does', async () => {
  const server = http.createServer((req, res) => { res.writeHead(req.url === '/api/status' ? 200 : 404, { 'content-type': 'application/json' }); res.end('{"ok":true}') })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const url = `http://127.0.0.1:${server.address().port}`
  try { assert.equal((await runSettings(['--wait', url, '5'])).code, 0) } finally { server.close() }
  assert.equal((await runSettings(['--wait', url, '1'])).code, 1)
  assert.equal((await runSettings(['--wait', 'http://192.168.0.5:8787', '1'])).code, 2)
})
