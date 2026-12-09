#!/usr/bin/env node
// Demo only. Sends one small synthetic scan to each detector of a `promptguard run` session (the Mod's and the Final
// Guard's) as soon as it reports ready, so the first real scan does not pay the model's first-call cost.
//   node src/demo-ui/live-hook/warmup.cjs [--wait SECONDS] [--report FILE]   (or PG_DEMO_WARMUP_REPORT=FILE)
// start-demo.cmd and start-demo.sh start it in the background just before `promptguard run`: the launcher starts the
// detectors and Claude Code in one step, so this waits beside it for the detectors to come up (the launcher is not
// changed). Prints nothing and always ends with 0: it must never disturb or hold the session.
// --report writes how long each detector took to get ready and to scan (numbers only).
'use strict'

const fs = require('fs')
const http = require('http')
const path = require('path')

const ROOT = path.resolve(__dirname, '../../..')
const SCAN_LIMIT_MS = 120000
// Synthetic lines of the kinds the detectors meet: an assignment, a connection string and plain prose.
const TEXT = [
  'DB_HOST=warmup-db.internal',
  'DB_PASSWORD=WarmUpOnly!00xSynthetic',
  'DATABASE_URL=postgresql://warmup_reader:WarmUpOnly!11ySynthetic@warmup-db.internal:5432/warmup',
  'This Synthetic text only loads the model before the first prompt.',
].join('\n')

function detectorUrls(env) {
  let config = {}
  try { config = JSON.parse(fs.readFileSync(path.join(ROOT, 'promptguard.config.json'), 'utf8')) } catch { /* defaults below */ }
  const port = (name, fallback) => Number(env[name]) || fallback
  return [
    `http://127.0.0.1:${port('PG_MOD_DETECTOR_PORT', config.modDetectorPort || 18771)}`,
    `http://127.0.0.1:${port('PG_GUARD_DETECTOR_PORT', config.guardDetectorPort || 18772)}`,
  ]
}

function request(url, { method = 'GET', body = null, timeoutMs }) {
  return new Promise(resolve => {
    const payload = body === null ? null : Buffer.from(JSON.stringify(body), 'utf8')
    const req = http.request(url, { method, timeout: timeoutMs, headers: payload ? { 'content-type': 'application/json', 'content-length': payload.length } : {} }, res => {
      res.resume()
      res.on('end', () => resolve(res.statusCode === 200))
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(false))
    req.end(payload || undefined)
  })
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function warm(name, url, waitMs) {
  const started = Date.now()
  let ready = false
  while (!ready && Date.now() - started < waitMs) {
    ready = await request(`${url}/ready`, { timeoutMs: 1000 })
    if (!ready) await sleep(250)
  }
  if (!ready) return { name, ok: false, ready_ms: null, scan_ms: null }
  const readyMs = Date.now() - started
  const ok = await request(`${url}/scan-batch`, { method: 'POST', body: { request_id: 'demo-warmup', items: [{ id: 0, source: 'warmup', text: TEXT }] }, timeoutMs: SCAN_LIMIT_MS })
  return { name, ok, ready_ms: readyMs, scan_ms: Date.now() - started - readyMs }
}

async function main() {
  const args = process.argv.slice(2)
  const option = name => { const at = args.indexOf(name); return at >= 0 ? args[at + 1] : null }
  const waitMs = (Number(option('--wait')) || 300) * 1000
  const [mod, guard] = detectorUrls(process.env)
  const rows = await Promise.all([warm('mod', mod, waitMs), warm('guard', guard, waitMs)])
  const report = option('--report') || process.env.PG_DEMO_WARMUP_REPORT
  if (report) {
    try {
      fs.mkdirSync(path.dirname(report), { recursive: true })
      fs.writeFileSync(report, JSON.stringify(rows, null, 2))
    } catch { /* a report that cannot be written is not worth a word */ }
  }
}

module.exports = { detectorUrls, TEXT }

if (require.main === module) main().catch(() => {}).finally(() => process.exit(0))
