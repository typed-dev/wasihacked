#!/usr/bin/env node
// Runs the read-only collector over SSH and prints its signals. It never gives a verdict: that takes judgement.
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createWriteStream, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const COLLECTOR = new URL('../skills/wasihacked/scripts/collect.sh', import.meta.url)
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const MAX_OUTPUT = 5_000_000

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
  npx wasihacked root@example.com
  npx wasihacked deploy@example.com -- -p 2222 -i ~/.ssh/key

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

function run(cmd, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] })
    let out = ''
    child.stdout.setEncoding('utf8').on('data', (d) => { out += d; if (out.length > MAX_OUTPUT) child.kill() })
    child.stdin.on('error', () => {}).end(input)
    child.on('error', (e) => reject(e.code === 'ENOENT' ? new Error(`${cmd} not found`) : e)).on('close', (code) => resolve({ code, out }))
  })
}

function saveEvidence(cmd, args, input, file) {
  return new Promise((resolve, reject) => {
    const out = createWriteStream(file, { flags: 'wx', mode: 0o600 })
    out.once('error', (e) => reject(e.code === 'EEXIST' ? new Error(`${file} already exists`) : e))
    out.once('open', () => {
      const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] })
      const hash = createHash('sha256')
      let size = 0
      child.stdout.on('data', (d) => { hash.update(d); size += d.length }).pipe(out)
      child.stdin.on('error', () => {}).end(input)
      const failed = (message) => { rmSync(file, { force: true }); reject(new Error(message)) }
      child.on('error', (e) => failed(e.code === 'ENOENT' ? `${cmd} not found` : e.message))
      let code
      child.on('exit', (c) => { code = c })
      out.on('finish', () => (code || !size ? failed(`evidence was not saved (exit ${code})`) : resolve({ size, sha256: hash.digest('hex') })))
    })
  })
}

const remote = (args) => {
  const bash = `bash -s -- ${args.join(' ')}`
  return `if [ "$(id -u)" = 0 ]; then exec ${bash}; elif sudo -n true 2>/dev/null; then exec sudo -n ${bash}; else echo "wasihacked: no passwordless sudo, results will be incomplete" >&2; exec ${bash}; fi`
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
  if (opt.days !== undefined && !/^[1-9]\d{0,3}$/.test(opt.days)) throw new Error('--days needs a number')

  const level = opt['fail-on']?.toUpperCase()
  if (level !== undefined && !LEVELS.includes(level)) throw new Error('--fail-on takes high, medium or low')
  if (opt.evidence && (level || opt.baseline)) throw new Error('--evidence cannot be combined with --fail-on or --baseline')
  // Read first: a broken baseline should not cost a full run.
  const baseline = opt.baseline ? readBaseline(opt.baseline) : null

  const args = opt.evidence ? ['--evidence'] : ['--days', opt.days ?? '14', ...(opt.quick ? ['--quick'] : [])]
  // Agent and X11 forwarding stay off: a compromised server can abuse them.
  const [cmd, cmdArgs] = opt.local ? ['bash', ['-s', '--', ...args]] : ['ssh', ['-a', '-x', '-T', ...sshArgs, '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=8', target, remote(args)]]
  const script = readFileSync(COLLECTOR, 'utf8').replaceAll('\r\n', '\n')
  const say = (s) => { if (process.stderr.isTTY) console.error(s) }

  if (opt.evidence) {
    say('Saving evidence, this can take a few minutes...')
    const { size, sha256 } = await saveEvidence(cmd, cmdArgs, script, opt.evidence)
    console.log(`${sha256}  ${opt.evidence}`)
    return console.error(`Saved ${(size / 1e6).toFixed(1)} MB. It is not masked and may contain malware: keep it private, do not run anything from it.`)
  }
  say(opt.local ? 'Reading this machine...' : `Reading ${target} over SSH...`)
  const { code, out } = await run(cmd, cmdArgs, script)
  const report = parse(out)
  if (!report.complete) throw new Error(code === 255 ? 'SSH connection failed' : `the collector did not finish (exit ${code})`)
  if (opt.save) writeFileSync(opt.save, clean(out), { flag: 'wx', mode: 0o600 })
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
