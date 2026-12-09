'use strict'

// PG_DETECTOR_PLACEHOLDER_KEY_FILTER: the Native Mod's and the Final Guard's detector workers (the same pgdetector,
// started as the supervisor starts them) both read it. With it on, neither finds an already masked connection string
// again; with it on for one worker only, the supervisor names it. Skipped when the project's Python is not installed.
// The masked text holds no secret (the password position is a placeholder), and the real one is synthetic.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const { spawn } = require('node:child_process')
const { after, describe, test } = require('node:test')
const { RuntimeSupervisor } = require('../../src/supervisor/runtime.cjs')

const ROOT = path.resolve(__dirname, '..', '..')
const PYTHON = process.env.PROMPTGUARD_PYTHON || path.join(ROOT, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python')
const OPTION = 'PG_DETECTOR_PLACEHOLDER_KEY_FILTER'
const SETTINGS = ['PG_DETECTOR_FILTERS', 'PG_DETECTOR_FILTER_DUMMY', OPTION, 'PG_DETECTOR_ENABLE', 'PG_DETECTOR_CANDIDATE_POLICY',
  'PG_ML_CHECKPOINT', 'PG_VERIFIER_BUNDLE', 'PG_GITLEAKS_BIN']
const MASKED = 'DATABASE_URL=postgresql://demo_reader:[PASSWORD_1]@demo-db.internal:5440/orders'
const SECRET = 'UriDemoOnly!53zSynthetic'
const TEXTS = [MASKED, `${MASKED}\nADMIN_PASSWORD=${SECRET}`, `DATABASE_URL=postgresql://demo_reader:${SECRET}@demo-db.internal:5440/orders`]
const children = []

const freePort = () => new Promise((resolve, reject) => {
  const probe = net.createServer()
  probe.once('error', reject)
  probe.listen(0, '127.0.0.1', () => {
    const { port } = probe.address()
    probe.close(() => resolve(port))
  })
})

// The shell's environment without any detector setting, plus `extra`: what safeServiceEnvironment() hands a worker.
function environment(extra) {
  const env = { ...process.env, PG_DETECTOR_DISABLE: 'gitleaks', PYTHONIOENCODING: 'utf-8' }
  for (const name of SETTINGS) delete env[name]
  return { ...env, ...extra }
}

async function worker(role, extra) {
  const port = await freePort()
  const child = spawn(PYTHON, [path.join(ROOT, 'src', 'detector', 'worker.py')], { cwd: ROOT, env: environment({ ...extra, PG_DETECTOR_PORT: String(port), PG_DETECTOR_ROLE: role }), stdio: 'ignore' })
  children.push(child)
  const url = `http://127.0.0.1:${port}`
  for (let attempt = 0; attempt < 600; attempt++) {
    try {
      const response = await fetch(`${url}/ready`)
      if (response.ok) return { url, ready: await response.json() }
    } catch { /* not up yet */ }
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  throw new Error(`${role} worker not ready`)
}

async function scan(url, source) {
  const response = await fetch(`${url}/scan-batch`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request_id: 'r', items: TEXTS.map((text, id) => ({ id, text, source })) }) })
  const result = await response.json()
  // Counts and filter names only; whether a finding is the synthetic secret, never the text.
  return result.items.map((item, index) => ({
    findings: item.findings.length,
    secret: item.findings.filter(finding => TEXTS[index].slice(finding.start, finding.end) === SECRET).length,
    filtered: item.filtered,
  }))
}

function check(transform, verification) {
  const services = new Map([
    ['transformDetector', { readyValue: transform }],
    ['verificationDetector', { readyValue: verification }],
    ['finalGuard', { env: {} }],
  ])
  const logs = []
  RuntimeSupervisor.prototype.checkFilterSettings.call({ service: name => services.get(name), log: (level, message) => logs.push([level, message]) })
  return { logs, mismatch: services.get('finalGuard').env.PG_DETECTOR_FILTER_MISMATCH }
}

describe('the placeholder key filter: the Mod\'s and the Guard\'s workers', { skip: !fs.existsSync(PYTHON) }, () => {
  after(() => { for (const child of children) child.kill() })

  test('on for both: both report it, neither finds the masked address again, the real secret stays', { timeout: 180_000 }, async () => {
    const on = { [OPTION]: 'on' }
    const [transform, verification] = await Promise.all([worker('transform', on), worker('verification', on)])
    for (const side of [transform, verification]) {
      assert.equal(side.ready.filter_settings[OPTION], 'on')
      assert.ok(side.ready.filters.includes('placeholder_key'))
    }
    const expected = [
      { findings: 0, secret: 0, filtered: { placeholder_key: 1 } },
      { findings: 1, secret: 1, filtered: { placeholder_key: 1 } },
      { findings: 1, secret: 1, filtered: {} },
    ]
    assert.deepEqual(await scan(transform.url, 'tool_result'), expected)
    assert.deepEqual(await scan(verification.url, 'outbound'), expected)
    assert.deepEqual(check(transform.ready, verification.ready), { logs: [], mismatch: '' })
  })

  test('not set: neither reports it and both find the masked address again, as before', { timeout: 180_000 }, async () => {
    const [transform, verification] = await Promise.all([worker('transform', {}), worker('verification', {})])
    const expected = [
      { findings: 1, secret: 0, filtered: {} },
      { findings: 2, secret: 1, filtered: {} },
      { findings: 1, secret: 1, filtered: {} },
    ]
    for (const side of [transform, verification]) {
      assert.deepEqual(side.ready.filter_settings, { PG_DETECTOR_FILTERS: 'on', PG_DETECTOR_FILTER_DUMMY: 'off' })
      assert.ok(!side.ready.filters.includes('placeholder_key'))
    }
    assert.deepEqual(await scan(transform.url, 'tool_result'), expected)
    assert.deepEqual(await scan(verification.url, 'outbound'), expected)
    assert.deepEqual(check(transform.ready, verification.ready), { logs: [], mismatch: '' })
  })

  test('on for one worker only is named', { timeout: 180_000 }, async () => {
    const [transform, verification] = await Promise.all([worker('transform', { [OPTION]: 'on' }), worker('verification', {})])
    const { logs, mismatch } = check(transform.ready, verification.ready)
    assert.equal(mismatch, OPTION)
    assert.equal(logs.length, 1)
    assert.equal(logs[0][0], 'warn')
    assert.ok(logs[0][1].includes(OPTION))
  })
})
