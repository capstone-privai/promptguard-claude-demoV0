// The demo's detector warm-up (src/demo-ui/live-hook/warmup.cjs). Synthetic values only.
//   node --test tests/demo-ui/warmup.test.cjs
'use strict'

const assert = require('node:assert/strict')
const { spawn } = require('node:child_process')
const http = require('node:http')
const path = require('node:path')
const test = require('node:test')

const ROOT = path.resolve(__dirname, '../..')
const WARMUP = path.join(ROOT, 'src/demo-ui/live-hook/warmup.cjs')

// A stand-in for a detector worker: /ready answers 503 until readyAfter ms have passed, /scan-batch records the call.
function fakeDetector({ readyAfter = 0 } = {}) {
  const started = Date.now()
  const calls = []
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
      const ready = Date.now() - started >= readyAfter
      if (req.method === 'GET' && req.url === '/ready') {
        res.writeHead(ready ? 200 : 503, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ ok: ready, ready }))
      }
      if (req.method === 'POST' && req.url === '/scan-batch') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        calls.push({ at: Date.now() - started, ready, body })
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ ok: true, request_id: body.request_id, items: body.items.map(item => ({ id: item.id, ok: true, findings: [] })) }))
      }
      res.writeHead(404)
      res.end()
    })
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({ server, calls, port: server.address().port })))
}

function run(args, env = {}) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [WARMUP, ...args], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.stderr.on('data', d => { out += d })
    child.on('close', code => resolve({ code, out }))
  })
}

test('each detector gets one synthetic scan, and only after it reports ready', async () => {
  const mod = await fakeDetector({ readyAfter: 600 })
  const guard = await fakeDetector()
  const started = Date.now()
  const result = await run(['--wait', '10'], { PG_MOD_DETECTOR_PORT: String(mod.port), PG_GUARD_DETECTOR_PORT: String(guard.port) })
  mod.server.close(); guard.server.close()
  assert.equal(result.code, 0)
  assert.equal(result.out, '', 'the warm-up prints nothing: it runs behind the session')
  assert.ok(Date.now() - started >= 600)
  for (const detector of [mod, guard]) {
    assert.equal(detector.calls.length, 1)
    assert.equal(detector.calls[0].ready, true)
    const { items } = detector.calls[0].body
    assert.ok(Array.isArray(items) && items.length >= 1)
    assert.ok(items.every(item => typeof item.text === 'string' && item.text.includes('Synthetic')))
  }
})

test('the ports come from promptguard.config.json when the environment does not name them', () => {
  const { detectorUrls } = require(WARMUP)
  const config = require(path.join(ROOT, 'promptguard.config.json'))
  assert.deepEqual(detectorUrls({}), [`http://127.0.0.1:${config.modDetectorPort}`, `http://127.0.0.1:${config.guardDetectorPort}`])
  assert.deepEqual(detectorUrls({ PG_MOD_DETECTOR_PORT: '19001', PG_GUARD_DETECTOR_PORT: '19002' }), ['http://127.0.0.1:19001', 'http://127.0.0.1:19002'])
})

test('a detector that never comes up ends the warm-up quietly, and the other one is still warmed', async () => {
  const guard = await fakeDetector()
  const result = await run(['--wait', '1'], { PG_MOD_DETECTOR_PORT: '9', PG_GUARD_DETECTOR_PORT: String(guard.port) })
  guard.server.close()
  assert.equal(result.code, 0)
  assert.equal(result.out, '')
  assert.equal(guard.calls.length, 1)
})

test('--report writes timings only: no text of the scan', async () => {
  const fs = require('node:fs')
  const os = require('node:os')
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pg-warmup-')), 'warmup.json')
  const mod = await fakeDetector()
  const guard = await fakeDetector()
  await run(['--wait', '10', '--report', file], { PG_MOD_DETECTOR_PORT: String(mod.port), PG_GUARD_DETECTOR_PORT: String(guard.port) })
  mod.server.close(); guard.server.close()
  const report = JSON.parse(fs.readFileSync(file, 'utf8'))
  assert.deepEqual(report.map(row => row.name), ['mod', 'guard'])
  for (const row of report) {
    assert.equal(row.ok, true)
    assert.equal(typeof row.ready_ms, 'number')
    assert.equal(typeof row.scan_ms, 'number')
  }
  assert.ok(!fs.readFileSync(file, 'utf8').includes('Synthetic'))
  fs.rmSync(path.dirname(file), { recursive: true, force: true })
})
