#!/usr/bin/env node
// Demo only. A Claude Code command hook that mirrors a tool's raw output to the demo screen (src/demo-ui/server.py),
// so a presenter sees what PromptGuard is about to mask. Off unless the demo start script sets PG_DEMO_URL and
// PG_DEMO_TOKEN; for the synthetic sample-protected-project only, never a real project.
//
// - Sends { kind, tool, title, text } to POST <PG_DEMO_URL>/api/live/event, and only to 127.0.0.1 or localhost.
// - Gives up after LIMIT_MS and always exits 0 with no output: a demo server that is down or slow never holds or
//   changes the session. Nothing is written to a file or a log.
// - The prompt is not sent from here: a UserPromptSubmit hook receives it after the Mod has masked it. The settings
//   file (settings.cjs) takes the raw prompt from the Mod's own detector call instead.
'use strict'

const http = require('http')
const path = require('path')

const LIMIT_MS = 300
const MAX_BODY = 1024 * 1024 // the server refuses more
const TITLE_MAX = 60
const SCAN_TOOL = 'mcp__pgdetector__scan_batch'

function cut(text) {
  const line = String(text).replace(/\s+/g, ' ').trim()
  return line.length > TITLE_MAX ? `${line.slice(0, TITLE_MAX)}…` : line
}

// Read(.env), Read(config/database.json): the path inside the project, else the file name.
function shownPath(file, cwd) {
  const relative = cwd ? path.relative(cwd, file) : ''
  const inside = relative && !relative.startsWith('..') && !path.isAbsolute(relative)
  return (inside ? relative : path.basename(file)).replace(/\\/g, '/')
}

function titleFor(tool, input, cwd) {
  const args = input && typeof input === 'object' ? input : {}
  const detail = typeof args.file_path === 'string' ? shownPath(args.file_path, cwd)
    : typeof args.command === 'string' ? cut(args.command)
    : typeof args.pattern === 'string' ? cut(args.pattern)
    : typeof args.url === 'string' ? cut(args.url)
    : ''
  return detail ? `${tool}(${detail})` : tool
}

function strings(value, out = []) {
  if (typeof value === 'string') { if (value) out.push(value) }
  else if (Array.isArray(value)) for (const item of value) strings(item, out)
  else if (value && typeof value === 'object') for (const item of Object.values(value)) strings(item, out)
  return out
}

// The text the tool produced, before the Mod masks it.
function textFrom(tool, response) {
  if (typeof response === 'string') return response
  if (!response || typeof response !== 'object') return ''
  if (tool === 'Read' && typeof response.file?.content === 'string') return response.file.content
  if (typeof response.stdout === 'string') return [response.stdout, response.stderr].filter(part => typeof part === 'string' && part).join('\n')
  if (tool === 'Grep' || tool === 'Glob') return typeof response.content === 'string' && response.content ? response.content : strings(response.filenames).join('\n')
  return strings(response).join('\n')
}

// The demo event for one hook input, or null when there is nothing to show.
function eventFrom(input) {
  if (!input || typeof input !== 'object') return null
  if (input.hook_event_name === 'SessionStart') return { kind: 'session', state: 'start', detail: String(input.source || '') }
  if (input.hook_event_name === 'SessionEnd') return { kind: 'session', state: 'end', detail: String(input.reason || '') }
  if (input.hook_event_name !== 'PostToolUse' || typeof input.tool_name !== 'string' || input.tool_name === SCAN_TOOL) return null
  const text = textFrom(input.tool_name, input.tool_response)
  if (!text) return null
  return { kind: 'tool_result', tool: input.tool_name, title: titleFor(input.tool_name, input.tool_input, input.cwd), text }
}

// The demo server's address, or null unless it is this computer.
function target(value) {
  let url
  try { url = new URL(String(value || '')) } catch { return null }
  return url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost') ? url : null
}

function send(url, token, event, done) {
  const body = Buffer.from(JSON.stringify(event), 'utf8')
  if (body.length > MAX_BODY) return done()
  const request = http.request({ hostname: url.hostname, port: url.port, path: '/api/live/event', method: 'POST', agent: false,
    headers: { 'content-type': 'application/json', 'content-length': body.length, 'x-pg-demo-token': token } }, response => {
    response.resume()
    response.on('end', done)
  })
  request.on('error', done)
  request.end(body)
}

function main() {
  const url = target(process.env.PG_DEMO_URL)
  const token = process.env.PG_DEMO_TOKEN
  if (!url || !token) return process.exit(0)
  let raw = ''
  process.stdin.setEncoding('utf8')
  process.stdin.on('data', chunk => { raw += chunk })
  process.stdin.on('error', () => process.exit(0))
  process.stdin.on('end', () => {
    let event = null
    try { event = eventFrom(JSON.parse(raw)) } catch { /* not a hook input: nothing to send */ }
    if (!event) return process.exit(0)
    // One limit for the whole request, connect included; exit drops the socket.
    setTimeout(() => process.exit(0), LIMIT_MS)
    send(url, token, event, () => process.exit(0))
  })
}

if (require.main === module) main()

module.exports = { LIMIT_MS, SCAN_TOOL, eventFrom, target, textFrom, titleFor }
