#!/usr/bin/env node
// Demo only. Writes the Claude Code settings file that attaches the demo hooks to one session:
//   node src/demo-ui/live-hook/settings.cjs --url http://127.0.0.1:8787 --out .runtime/demo-live/settings.json
//   promptguard run -- --settings .runtime/demo-live/settings.json
// start-demo.cmd and start-demo.sh do both, and also use: --new-token (prints a random token), --wait URL SECONDS.
// The launcher passes everything after `--` to Claude Code, so the Mod, the Guard and the launcher stay as they are.
// For the synthetic sample-protected-project only.
//
// What is attached, and why this way (measured on Claude Code 2.1.291, docs/DEMO_LIVE_SESSION.md):
// - Tool output: a PostToolUse command hook (send.cjs). It receives the output before the Mod masks it.
// - Prompt: a UserPromptSubmit hook receives the prompt after the Mod has masked it, so the raw prompt is taken from
//   the Mod's own detector call (PreToolUse of mcp__pgdetector__scan_batch, the item with source "user_prompt").
//   That call happens dozens of times a turn, and a node process for each added about 4 s a turn; an HTTP hook adds
//   0.1 to 0.5 s. The server keeps the user_prompt item and drops the rest of the body at once.
// - Session start and end: command hooks (an HTTP hook does not run at SessionStart).
// The token is not written here: Claude Code fills $PG_DEMO_TOKEN from the environment when it sends.
'use strict'

const crypto = require('crypto')
const fs = require('fs')
const http = require('http')
const path = require('path')
const { SCAN_TOOL, target } = require('./send.cjs')

// Tools whose output is worth showing. A list, so the hook never runs for the Mod's detector call.
const TOOLS = 'Read|Bash|PowerShell|Grep|Glob|WebFetch|WebSearch|Task|Agent|NotebookRead'
const HTTP_TIMEOUT_SECONDS = 0.3

function buildSettings({ url, send }) {
  const base = target(url)
  if (!base) throw new Error('the demo server must be http://127.0.0.1:<port> or http://localhost:<port>')
  const command = { type: 'command', command: `node "${String(send).replace(/\\/g, '/')}"`, timeout: 5 }
  return {
    hooks: {
      PreToolUse: [{ matcher: SCAN_TOOL, hooks: [{ type: 'http', url: `${base.origin}/api/live/hook`, timeout: HTTP_TIMEOUT_SECONDS, headers: { 'X-PG-Demo-Token': '$PG_DEMO_TOKEN' }, allowedEnvVars: ['PG_DEMO_TOKEN'] }] }],
      PostToolUse: [{ matcher: TOOLS, hooks: [command] }],
      SessionStart: [{ hooks: [command] }],
      SessionEnd: [{ hooks: [command] }],
    },
  }
}

// Waits until the demo server answers /api/status: 0 when it does, 1 when the seconds run out.
function wait(url, seconds) {
  const base = target(url)
  if (!base) { console.error('the demo server must be http://127.0.0.1:<port> or http://localhost:<port>'); return process.exit(2) }
  const deadline = Date.now() + seconds * 1000
  const again = () => (Date.now() >= deadline ? process.exit(1) : setTimeout(attempt, 500))
  const attempt = () => {
    const request = http.get(`${base.origin}/api/status`, { agent: false, timeout: 2000 }, response => {
      response.resume()
      response.on('end', () => (response.statusCode === 200 ? process.exit(0) : again()))
    })
    request.on('timeout', () => request.destroy())
    request.on('error', again)
  }
  attempt()
}

function main(args) {
  // For the start scripts: a random token for this run, and a wait for the server window to be ready.
  if (args[0] === '--new-token') return process.stdout.write(crypto.randomBytes(24).toString('hex'))
  if (args[0] === '--wait') return wait(args[1], Number(args[2]) || 240)
  const option = name => { const at = args.indexOf(name); return at >= 0 ? args[at + 1] : undefined }
  const url = option('--url') || process.env.PG_DEMO_URL
  const out = option('--out')
  if (!url || !out) { console.error('usage: settings.cjs --url http://127.0.0.1:PORT --out FILE'); process.exit(2) }
  const text = `${JSON.stringify(buildSettings({ url, send: path.join(__dirname, 'send.cjs') }), null, 2)}\n`
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true })
  fs.writeFileSync(out, text)
}

if (require.main === module) {
  try { main(process.argv.slice(2)) } catch (error) { console.error(error.message); process.exit(2) }
}

module.exports = { SCAN_TOOL, TOOLS, buildSettings }
