#!/usr/bin/env node
// Runs the read-only collector over SSH and prints its signals. It never gives a verdict: that takes judgement.
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createWriteStream, existsSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const COLLECTOR = new URL('../skills/wasihacked/scripts/collect.sh', import.meta.url)
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const MAX_OUTPUT = 5_000_000
const CONNECT_SECONDS = 10

const HELP = `wasihacked ${version}: was my Linux server hacked?

Usage
  npx wasihacked [options] [user@]host [-- ssh options]
  sudo npx wasihacked --local

Options
  --local            check this machine instead of connecting over SSH
  --days N           what counts as recent (default 14)
  --quick            skip package checksums
  --save FILE        also write the full report to FILE
  --evidence FILE    save logs and running binaries to FILE (.tar.gz) and stop;
                     not masked, may contain malware, keep it private
  --json             print the result as JSON
  --baseline FILE    compare with an earlier --json result: what is in it counts as known
  --fail-on LEVEL    for CI: exit with 1 on a signal of this level or higher
                     (high, medium or low) that is not in the baseline
  -h, --help
  -v, --version

Examples
  npx wasihacked root@203.0.113.10
  npx wasihacked deploy@my-server -- -p 2222 -i ~/.ssh/key

Exit codes: 0 done, 1 stopped by --fail-on, 2 the check could not run.
It only reads. Use it on servers you own or may investigate.`

// [title, when it can be normal]
export const CODES = {
  CONTAINER_HOST_ACCESS: ['Container can control the host', 'normal for Traefik, Portainer, Watchtower and CI runners'],
  CONTAINER_HOST_ROOT: ['Container mounts the whole host disk', 'normal for backup and monitoring agents you installed'],
  CONTAINER_MINER: ['Container looks like a cryptominer', 'normal only if you mine on purpose'],
  CRON_SUSPICIOUS: ['Suspicious cron job', 'normal only if you know the script and its address'],
  DOCKER_API_EXPOSED: ['Docker API without TLS', 'harmless only if a firewall blocks it'],
  FILE_DIVERTED: ['System file replaced through dpkg-divert', 'usual in container images'],
  FILE_IMMUTABLE: ['File locked against changes', 'normal if you hardened it yourself'],
  FILE_SETUID: ['Unknown setuid-root file', 'normal for browser sandboxes and vendor agents, not in /tmp'],
  FILE_UNOWNED: ['System program not from any package', 'normal if you installed it by hand'],
  HISTORY_DISABLED: ['Shell history turned off', 'normal if you did it yourself'],
  HISTORY_SUSPICIOUS: ['Download-and-run command in shell history', 'normal for installers such as Docker or nvm'],
  KMOD_HIDDEN: ['Hidden kernel module', 'run again; if it stays, stop trusting this server'],
  LD_PRELOAD_ENV: ['Library forced into every login', 'rarely normal'],
  LD_PRELOAD_FILE: ['Library forced into every program', 'rarely normal; tools on this server may be lying'],
  LOGIN_AFTER_BRUTEFORCE: ['Password login after many failures', 'normal only if the address is yours'],
  LOGIN_ROOT_PASSWORD: ['Root logged in by password', 'normal only if the address is yours'],
  LOG_DISABLED: ['System log turned off', 'normal if you did it yourself'],
  NET_ODD_PORT: ['Connection to a port used by miners and bots', 'normal for some internal services'],
  NET_PACKET_SOCKET: ['Program listens to raw network traffic', 'normal for DHCP and monitoring'],
  NOT_ROOT: ['Ran without root', 'most checks are incomplete'],
  PAM_EXEC: ['Login runs an external program', 'normal for login notifications'],
  PAM_UNOWNED: ['Unknown login module', 'normal only for MFA built from source; can steal passwords'],
  PKG_FILE_MODIFIED: ['System file differs from its package', 'normal only if you patched it'],
  PROC_DELETED_EXE: ['Running program was deleted from disk', 'can happen after an upgrade'],
  PROC_FAKE_KTHREAD: ['Process poses as a kernel thread', 'rarely normal'],
  PROC_HIDDEN: ['Process hidden from the system', 'run again; if it stays, stop trusting this server'],
  PROC_HIDDEN_FROM_PS: ['Process hidden from ps', 'run again; if it stays, ps may be replaced'],
  PROC_HIDDEN_PATH: ['Program runs from a hidden directory', 'normal for some developer tools'],
  PROC_LD_PRELOAD: ['Library forced into a process', 'normal for jemalloc and monitoring agents'],
  PROC_MEMFD: ['Program runs only from memory', 'normal for some container runtimes'],
  PROC_MINER: ['Cryptominer process', 'normal only if you mine on purpose'],
  PROC_REPLACED_EXE: ['Program was updated but not restarted', 'normal after an upgrade'],
  PROC_REVERSE_SHELL: ['Shell connected to the network', 'rarely normal'],
  PROC_SERVICE_SHELL: ['Service account runs a shell', 'normal if the app calls scripts'],
  PROC_TMP_EXE: ['Program runs from a temporary directory', 'normal during installs and builds'],
  PROMPT_INJECTION: ['Text that tries to instruct an AI', 'can be ordinary documentation'],
  SSH_KEYS_COMMAND: ['SSH keys come from a command', 'normal for company logins'],
  SSH_KEYS_FILE: ['SSH keys in an unusual place', 'normal if you configured it'],
  SSH_KEY_KNOWN_BAD: ['SSH key label used by a botnet', 'never expected'],
  SSH_KEY_RECENT: ['SSH keys changed recently', 'normal if you added a key'],
  SSH_KEY_SERVICE_USER: ['SSH key on a service account', 'normal for git and deploy accounts'],
  SSH_RC: ['Script runs at every SSH login', 'normal if you wrote it'],
  STARTUP_SUSPICIOUS: ['Suspicious startup command', 'normal only if you know the script'],
  TMP_EXECUTABLE: ['Program in a temporary directory', 'often left by installers'],
  UNIT_HIDDEN_PATH: ['Service starts from a hidden directory', 'normal for some developer tools'],
  UNIT_SUSPICIOUS: ['Suspicious system service', 'normal only if you know the program'],
  USER_NO_PASSWORD: ['Account without a password', 'dangerous either way'],
  USER_UID0: ['Second root account', 'rarely normal'],
  WEBSHELL: ['Possible web shell', 'some old or packed PHP code looks like this'],
}

// The server may be hostile: drop anything that could drive the terminal.
export const clean = (s) => s.replace(/[^\t\n\x20-\x7e]/g, '?')

const fields = (line, n) => {
  const parts = line.split(' | ')
  return [...parts.slice(0, n - 1), parts.slice(n - 1).join(' | ')]
}

export function parse(text) {
  const r = { complete: false, host: '', findings: [], timeline: [], coverage: [], keys: [], logins: [], notices: [] }
  const lines = clean(text).trimEnd().split('\n')
  r.complete = lines.at(-1) === 'END wasihacked'
  let section = ''
  for (const line of lines) {
    if (line.startsWith('== ')) section = line.slice(3)
    else if (line.startsWith('| ')) {
      const s = line.slice(2)
      if (section === 'HOST' && s.startsWith('os=')) r.host = s
      if (section.startsWith('SSH AUTHORIZED KEYS') && / #\d+ /.test(s)) r.keys.push(s)
      if (section === 'LOGINS' && s.startsWith('accepted: ')) r.logins.push(s.slice(10))
    } else if (line.startsWith('FINDING | ')) {
      const [, severity, code, source, detail] = fields(line, 5)
      if (/^(HIGH|MEDIUM|LOW)$/.test(severity) && /^[A-Z0-9_]+$/.test(code)) r.findings.push({ severity, code, source, detail })
    } else if (line.startsWith('TIMELINE | ')) {
      const [, time, source, event] = fields(line, 4)
      if (/^\d{4}-\d\d-\d\dT[\d:]+Z$/.test(time)) r.timeline.push({ time, source, event })
    } else if (line.startsWith('COVERAGE | ')) {
      const [, area, status, reason] = fields(line, 4)
      r.coverage.push({ area, status, reason })
    } else if (/^NOTICE \| [A-Z]+_CUT \| /.test(line)) r.notices.push(fields(line, 3)[2])
  }
  return r
}

const LEVELS = ['LOW', 'MEDIUM', 'HIGH']

// The same signal on another day: process, container and counter numbers change, the rest should not.
export const identity = (f) => [f.code, f.source, f.detail].join('|')
  .replace(/\/proc\/\d+/g, '/proc/N').replace(/\bp?pid=\d+/g, 'pid=N').replace(/\bcontainer=[0-9a-f]+/g, 'container=N')
  .replace(/docker inspect [0-9a-f]{12}/g, 'docker inspect N').replace(/\.\d+\.[a-z0-9]{25}\b/g, '')
  .replace(/after \d+ failed/g, 'after N failed').replace(/\|line \d+:/g, '|line N:')

const keyId = (k) => k.replace(/ #\d+ /, ' ')

export function compare(before, now) {
  const known = new Set(before.findings.map(identity))
  const keys = new Set(before.keys.map(keyId))
  const logins = (r) => r.logins.map((l) => l.match(/^user=\S+ from=\S+/)?.[0]).filter(Boolean)
  const oldLogins = new Set(logins(before))
  return {
    findings: now.findings.filter((f) => !known.has(identity(f))),
    keys: now.keys.filter((k) => !keys.has(keyId(k))),
    logins: logins(now).filter((l) => !oldLogins.has(l)),
  }
}

// Reasons to stop a CI job. A new key counts as MEDIUM; a new login address does not count, CI runners change theirs.
export function failures(r, level, changes = null) {
  const min = LEVELS.indexOf(level)
  const out = (changes?.findings ?? r.findings).filter((f) => f.code !== 'NOT_ROOT' && LEVELS.indexOf(f.severity) >= min).map((f) => `${f.severity} ${CODES[f.code]?.[0] ?? f.code}: ${f.source}`)
  if (min <= 1) out.push(...(changes?.keys ?? []).map((k) => `MEDIUM New SSH key: ${k}`))
  if (r.findings.some((f) => f.code === 'NOT_ROOT')) out.push('the check ran without root, so it cannot pass')
  return out
}

function readBaseline(file) {
  let b
  try { b = JSON.parse(readFileSync(file, 'utf8')) } catch (e) { throw new Error(`cannot read the baseline ${file}: ${e.code ?? 'not JSON'}`) }
  if (!b?.complete || ![b.findings, b.keys, b.logins].every(Array.isArray)) throw new Error(`${file} is not a result of --json`)
  return b
}

export function render(r, { color = false, target = '', width = 150, changes = null } = {}) {
  const c = (code) => (s) => (color ? `\u001b[${code}m${s}\u001b[0m` : s)
  const bold = c(1), dim = c(2), red = c('1;31'), yellow = c('1;33')
  const cut = (s) => (s.length > width ? `${s.slice(0, width - 3)}...` : s)
  const count = (sev) => r.findings.filter((f) => f.severity === sev).length
  const [high, medium] = [count('HIGH'), count('MEDIUM')]
  const out = ['', `${bold('wasihacked')} ${dim(target)}`, '']
  if (high) out.push(red(`Strong signs of a break-in: ${high} to verify`))
  else if (medium) out.push(yellow(`${medium} thing${medium > 1 ? 's' : ''} to look at`))
  else out.push(bold('No known signs of a break-in found.'), 'This does not mean the server is clean: a hacked server can lie.')
  if (high || medium) out.push(dim('These are signals, not a verdict. Do not delete or stop anything before you save the evidence.'))
  out.push('')

  if (changes) {
    const items = [...changes.findings.map((f) => `${f.severity}  ${CODES[f.code]?.[0] ?? f.code}: ${f.source}`), ...changes.keys.map((k) => `key  ${k}`), ...changes.logins.map((l) => `login  ${l}`)]
    out.push(bold(items.length ? 'New since the baseline' : 'Nothing new since the baseline'), ...items.map((i) => cut(`  ${i}`)), '')
  }

  for (const [sev, tone] of [['HIGH', red], ['MEDIUM', yellow], ['LOW', dim]]) {
    const groups = Map.groupBy ? Map.groupBy(r.findings.filter((f) => f.severity === sev), (f) => f.code) : group(r.findings.filter((f) => f.severity === sev))
    if (groups.size) out.push(tone(sev))
    for (const [code, items] of groups) {
      const [title, hint] = CODES[code] ?? [code, 'see references/findings.md']
      out.push(`  ${bold(title)}  ${dim(hint)}`)
      for (const f of items.slice(0, 4)) out.push(cut(`    ${f.source}: ${f.detail}`))
      if (items.length > 4) out.push(dim(`    ... ${items.length - 4} more`))
    }
    if (groups.size) out.push('')
  }

  // File changes arrive in bursts; keep room for logins and new accounts.
  const events = r.timeline.filter((e) => !e.event.includes('package(s) installed'))
  const fromLogs = events.filter((e) => !/^(ctime of |\/proc\/)/.test(e.source)).slice(-8)
  const others = events.filter((e) => !fromLogs.includes(e) && /^(ctime of |\/proc\/)/.test(e.source)).slice(fromLogs.length - 15)
  const shown = events.filter((e) => fromLogs.includes(e) || others.includes(e))
  if (shown.length) out.push(bold('Latest events (UTC)'), ...shown.map((e) => cut(`  ${e.time.slice(0, 16).replace('T', ' ')}  ${e.event}  [${e.source}]`)), '')
  if (r.keys.length || r.logins.length) {
    out.push(bold('Do you recognise all of these?'), ...r.keys.slice(0, 20).map((k) => cut(`  key    ${k}`)))
    out.push(...r.logins.slice(0, 20).map((l) => cut(`  login  ${l}`)))
    const more = Math.max(0, r.keys.length - 20) + Math.max(0, r.logins.length - 20)
    if (more) out.push(dim(`  ... ${more} more, use --save to see all`))
    out.push('')
  }
  const gaps = r.coverage.filter((x) => x.status !== 'ok')
  if (gaps.length) out.push(bold('Not fully checked'), ...gaps.map((g) => cut(dim(`  ${g.area}: ${g.reason || g.status}`))), '')
  for (const n of r.notices) out.push(yellow(n), '')
  out.push(dim('Nothing was changed on the server.'), dim('For an investigation and a verdict, use the agent skill: npx skills add typed-dev/wasihacked'), '')
  return out.join('\n')
}

function group(items) { // Map.groupBy needs Node 21
  const m = new Map()
  for (const f of items) m.set(f.code, [...(m.get(f.code) ?? []), f])
  return m
}

function progress() {
  const live = process.stderr.isTTY
  const frames = '|/-\\'
  let text = '', tick = 0, timer = null
  const wipe = () => { if (live && timer) process.stderr.write('\r\u001b[K') }
  const draw = () => process.stderr.write(`\r\u001b[K${frames[tick++ % frames.length]} ${text}`)
  return {
    // Plain line: ssh may ask for a password or a host key right after it.
    say(line) { if (live) { this.stop(); console.error(line) } },
    step(next) { text = next; if (live) { timer ??= setInterval(draw, 120); draw() } },
    log(line) { wipe(); console.error(line) },
    stop() { wipe(); clearInterval(timer); timer = null },
  }
}

function askHidden(question) {
  return new Promise((resolve, reject) => {
    const { stdin, stderr } = process
    // Echo goes off before the question appears, or a fast paste would show.
    stdin.setRawMode(true); stderr.write(question); stdin.setEncoding('utf8'); stdin.resume()
    let value = ''
    const finish = (fn) => { stdin.setRawMode(false); stdin.pause(); stdin.off('data', read); stderr.write('\n'); fn() }
    const read = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return finish(() => resolve(value))
        if (ch === '\u0003' || ch === '\u0004') return finish(() => reject(new Error('cancelled')))
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1)
        else if (ch >= ' ') value += ch
      }
    }
    stdin.on('data', read)
  })
}

// Runs in bash on the server whatever the login shell is, so it must not contain single quotes.
// The password is tried once on its own. In the real run everything before "#start" is dropped,
// so a password that sudo did not ask for is never executed as a command.
const remote = (args) => {
  const run = `exec bash -s -- ${args.join(' ')}`
  return `bash -c '
if [ "$(id -u)" = 0 ]; then echo "# auth root"; ${run}; fi
if ! command -v sudo >/dev/null 2>&1; then echo "# auth none"; ${run}; fi
if sudo -n true 2>/dev/null; then echo "# auth sudo"; exec sudo -n ${run.slice(5)}; fi
echo "# auth password"
while IFS= read -r p && [ -n "$p" ]; do
  if printf "%s\\n" "$p" | sudo -k -S -p "" true >/dev/null 2>&1; then
    echo "# auth ok"
    { printf "%s\\n#start\\n" "$p"; unset p; exec cat; } |
      sudo -k -S -p "" bash -c "while IFS= read -r l; do [ \\"\\$l\\" = \\"#start\\" ] && break; done; ${run}"
    exit
  fi
  echo "# auth wrong"
done
echo "# auth none"; ${run}
'`
}

function capture(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'ignore'] })
    let out = ''
    child.stdout.setEncoding('utf8').on('data', (d) => { out += d })
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`${cmd} is not installed`) : e)).on('close', () => resolve(out))
  })
}

// Talks to the server until the collector starts, then passes its raw output to sink(chunk, stdout).
function session([cmd, args], script, ui, { user, first, sink }) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
    let started = false, head = Buffer.alloc(0), errors = '', errRest = '', tries = 0, asking = false
    const start = () => { started = true; ui.step(first); child.stdin.end(script) }
    const password = async (retry) => {
      ui.stop()
      if (!process.stdin.isTTY || !process.stderr.isTTY || ++tries > 3) return child.stdin.write('\n')
      if (retry) console.error('sudo refused. Wrong password, or this user may not use sudo.')
      else console.error(`Root access is needed for a full result. If this server is hacked, the attacker may see the password you type:\ndo not use it anywhere else, and change it from another machine afterwards. It is sent over SSH and not saved.`)
      child.stdin.write(`${await askHidden(`sudo password for ${user} (Enter to go on without it): `)}\n`)
      ui.step('Checking the password')
    }
    const onAuth = (auth) => {
      if (auth === 'password' || auth === 'wrong') {
        if (asking) return
        asking = true
        password(auth === 'wrong').then(() => { asking = false }, (e) => { child.kill(); reject(e) })
      } else {
        if (auth === 'none') ui.log('No root access: the result will be incomplete.')
        start()
      }
    }
    child.stdout.on('data', (d) => {
      if (started) return sink(d, child.stdout, true)
      head = Buffer.concat([head, d])
      for (let i; !started && (i = head.indexOf(10)) >= 0;) {
        const line = head.subarray(0, i + 1)
        head = head.subarray(i + 1)
        const auth = line.toString('latin1').match(/^# auth (root|none|sudo|password|ok|wrong)\n$/)?.[1]
        if (auth) onAuth(auth)
        // Login noise, or a key limited to one command, which never asks.
        else sink(line, child.stdout, false)
      }
      if (started && head.length) sink(head, child.stdout, true)
    })
    child.stderr.setEncoding('utf8').on('data', (d) => {
      errors = (errors + d).slice(-4000)
      const lines = (errRest + d).replaceAll('\r', '').split('\n'); errRest = lines.pop()
      for (const line of lines) {
        const step = line.match(/^# step ([A-Za-z ]{1,40})$/)
        if (step) ui.step(`Checking ${step[1]}`)
        else if (line.trim() && !line.startsWith('Pseudo-terminal')) ui.log(clean(line))
      }
    })
    child.stdin.on('error', () => {})
    if (cmd === 'bash') start()
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`${cmd} is not installed`) : e)).on('close', (code) => {
      if (errRest.trim()) ui.log(clean(errRest))
      resolve({ code, errors })
    })
  })
}

async function readReport(command, script, ui, user) {
  let out = ''
  const { code, errors } = await session(command, script, ui, {
    user, first: 'Reading the server',
    sink: (d, stdout) => { out += d.toString('latin1'); if (out.length > MAX_OUTPUT) stdout.destroy() },
  })
  return { out, code, errors }
}

async function saveEvidence(command, script, ui, user, file) {
  const out = createWriteStream(file, { flags: 'wx', mode: 0o600 })
  await new Promise((resolve, reject) => out.once('open', resolve).once('error', reject))
  const hash = createHash('sha256')
  let size = 0, magic = Buffer.alloc(0)
  try {
    const { code, errors } = await session(command, script, ui, {
      user, first: 'Saving evidence',
      sink: (d, stdout, started) => {
        if (!started) return // login noise would corrupt the archive
        if (magic.length < 2) magic = Buffer.concat([magic, d]).subarray(0, 2)
        hash.update(d); size += d.length
        ui.step(`Saving evidence, ${(size / 1e6).toFixed(1)} MB`)
        if (!out.write(d)) { stdout.pause(); out.once('drain', () => stdout.resume()) }
      },
    })
    if (code === 255 && !size) return { code, errors }
    if (code || magic.toString('hex') !== '1f8b') throw new Error(`evidence was not saved (exit ${code})`)
    await new Promise((resolve, reject) => { out.once('error', reject); out.end(resolve) })
    return { code, errors, size, sha256: hash.digest('hex') }
  } finally {
    if (!out.writableFinished) { out.destroy(); rmSync(file, { force: true }) }
  }
}

export function connects(host, port, timeout) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port, autoSelectFamily: true })
    const done = (error) => { s.destroy(); resolve(error) }
    s.setTimeout(timeout, () => done('ETIMEDOUT')).once('connect', () => done(null)).once('error', (e) => done(e.code ?? e.errors?.[0]?.code ?? 'ERROR'))
  })
}

export function explain(code, host, port) {
  const where = `${host}:${port}`
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return `cannot find ${host}. Check the address and your connection.`
  if (code === 'ECONNREFUSED') return `${where} refused the connection. SSH may use another port: add -- -p PORT`
  if (code === 'ETIMEDOUT') return `${where} did not answer in ${CONNECT_SECONDS} seconds. Check the address, the port, and whether a firewall or VPN is in the way.`
  return `cannot reach ${where} (${code})`
}

export function explainSsh(errors, target) {
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED/.test(errors)) return 'the server key has changed. If you did not reinstall the server, stop: someone may be in the middle, or the server was replaced.'
  if (/Host key verification failed/.test(errors)) return `the server key is not trusted yet. Run "ssh ${target}" once and confirm it.`
  if (/Permission denied/.test(errors)) return `SSH login was refused. Check that "ssh ${target}" works, or pick a key: -- -i ~/.ssh/key`
  if (/timed out/i.test(errors)) return 'SSH timed out'
  return `the SSH connection failed. Check that "ssh ${target}" works.`
}

async function reach(target, sshArgs, args, ui) {
  const cfg = await capture('ssh', ['-G', ...sshArgs, target])
  const get = (name) => cfg.match(new RegExp(`^${name} (.+)$`, 'm'))?.[1]
  const host = get('hostname')
  const port = Number(get('port')) || 22
  ui.say(`Connecting to ${target}${host && !target.endsWith(host) ? ` (${host})` : ''}...`)
  if (host && [get('proxyjump'), get('proxycommand')].every((v) => !v || v === 'none')) {
    const problem = await connects(host, port, CONNECT_SECONDS * 1000)
    if (problem) throw new Error(explain(problem, host, port))
  }
  const defaults = ['-o', `ConnectTimeout=${CONNECT_SECONDS}`, '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=8']
  // Agent and X11 forwarding stay off: a compromised server can abuse them.
  return { user: host ? `${get('user')}@${host}` : target, command: ['ssh', ['-a', '-x', '-T', ...sshArgs, ...defaults, target, remote(args)]] }
}

async function main(argv) {
  const split = argv.indexOf('--')
  const sshArgs = split < 0 ? [] : argv.slice(split + 1)
  const { values: opt, positionals } = parseArgs({
    args: split < 0 ? argv : argv.slice(0, split),
    allowPositionals: true,
    options: {
      local: { type: 'boolean' }, quick: { type: 'boolean' }, json: { type: 'boolean' },
      days: { type: 'string' }, save: { type: 'string' }, baseline: { type: 'string' }, 'fail-on': { type: 'string' }, evidence: { type: 'string' },
      help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
    },
  })
  if (opt.version) return console.log(version)
  if (opt.help || (!opt.local && !positionals.length)) return console.log(HELP)
  const target = positionals[0]
  if (opt.local ? positionals.length || sshArgs.length : positionals.length !== 1) throw new Error('give one server, or --local alone')
  if (target && !/^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$/.test(target)) throw new Error('not a valid host')
  if (target && /(^|[@.])example\.(com|org|net)$/i.test(target)) throw new Error(`${target} is only an example. Put your own server there, like root@203.0.113.10`)
  if (opt.days !== undefined && !/^[1-9]\d{0,3}$/.test(opt.days)) throw new Error('--days needs a number')

  const level = opt['fail-on']?.toUpperCase()
  if (level !== undefined && !LEVELS.includes(level)) throw new Error('--fail-on takes high, medium or low')
  if (opt.evidence && (level || opt.baseline)) throw new Error('--evidence cannot be combined with --fail-on or --baseline')
  // Read first: a broken baseline should not cost a full run.
  const baseline = opt.baseline ? readBaseline(opt.baseline) : null

  for (const file of [opt.evidence, opt.save]) if (file && existsSync(file)) throw new Error(`${file} already exists`)

  const args = opt.evidence ? ['--evidence'] : ['--progress', '--days', opt.days ?? '14', ...(opt.quick ? ['--quick'] : [])]
  const script = readFileSync(COLLECTOR, 'utf8').replaceAll('\r\n', '\n')
  const ui = progress()
  let result
  try {
    const { command, user } = opt.local ? { command: ['bash', ['-s', '--', ...args]] } : await reach(target, sshArgs, args, ui)
    result = opt.evidence ? await saveEvidence(command, script, ui, user, opt.evidence) : await readReport(command, script, ui, user)
  } finally { ui.stop() }
  if (result.code === 255 && !opt.local) throw new Error(explainSsh(result.errors, target))

  if (opt.evidence) {
    console.log(`${result.sha256}  ${opt.evidence}`)
    return console.error(`Saved ${(result.size / 1e6).toFixed(1)} MB. It is not masked and may contain malware: keep it private, do not run anything from it.`)
  }
  const report = parse(result.out)
  if (!report.complete) throw new Error(`the collector did not finish (exit ${result.code})`)
  if (opt.save) writeFileSync(opt.save, clean(result.out), { flag: 'wx', mode: 0o600 })
  const changes = baseline && compare(baseline, report)
  if (opt.json) console.log(JSON.stringify({ version, ...report, ...(changes && { changes }) }, null, 2))
  else console.log(render(report, { changes, color: process.stdout.isTTY && !process.env.NO_COLOR, target: opt.local ? 'this machine' : target, width: process.stdout.columns || 150 }))
  const reasons = level ? failures(report, level, changes) : []
  if (reasons.length) {
    console.error(`wasihacked: stopped by --fail-on ${level.toLowerCase()}`)
    for (const reason of reasons) console.error(`  ${reason}`)
    process.exitCode = 1
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => { console.error(`wasihacked: ${e.code === 'EEXIST' ? `${e.path} already exists` : e.message}`); process.exitCode = 2 })
}
