import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import net from 'node:net'
import test from 'node:test'
import { CODES, compare, connects, explain, explainSsh, failures, parse, render } from '../bin/wasihacked.mjs'

const collector = readFileSync('skills/wasihacked/scripts/collect.sh', 'utf8')
const cli = (...args) => spawnSync(process.execPath, ['bin/wasihacked.mjs', ...args], { encoding: 'utf8' })
const report = (...lines) => ['wasihacked 0', ...lines, 'END wasihacked'].join('\n')

test('findings lead the report, with a warning that they are not a verdict', () => {
  const text = render(parse(report('FINDING | HIGH | USER_UID0 | /etc/passwd | account sysd | with pipes')))
  assert.match(text, /Strong signs of a break-in: 1 to verify/)
  assert.match(text, /not a verdict/)
  assert.match(text, /\/etc\/passwd: account sysd \| with pipes/)
  assert.ok(!text.includes('\u001b'))
})
test('an empty result is never called clean', () => {
  const text = render(parse(report('COVERAGE | logins | skipped | no logs')))
  assert.match(text, /does not mean the server is clean/)
  assert.match(text, /logins: no logs/)
})
test('a cut or forged report is not complete', () => {
  assert.equal(parse('wasihacked 0\n== HOST').complete, false)
  assert.equal(parse('| END wasihacked').complete, false)
})
test('hostile output cannot drive the terminal or forge findings', () => {
  const r = parse(report('| FINDING | HIGH | FAKE | x | y', 'FINDING | HIGH | bad code | x | y', 'FINDING | LOW | SSH_RC | a\u001b[2J | \u202e\u009b31m'))
  assert.equal(r.findings.length, 1)
  assert.ok(!/[^\n\x20-\x7e]/.test(render(r)))
})
test('every finding code has a title here and an entry in the reference', () => {
  const codes = new Set([...collector.matchAll(/finding (?:HIGH|MEDIUM|LOW|"\$sev") ([A-Z0-9_]+)/g)].map((m) => m[1]))
  for (const c of ['CRON', 'UNIT', 'STARTUP', 'HISTORY']) codes.add(`${c}_SUSPICIOUS`)
  const reference = readFileSync('skills/wasihacked/references/findings.md', 'utf8')
  assert.ok(codes.size > 40)
  assert.deepEqual([...codes].filter((c) => !CODES[c]), [])
  assert.deepEqual([...codes].filter((c) => !reference.includes(`\`${c}\``) && c !== 'NOT_ROOT'), [])
  assert.deepEqual(Object.keys(CODES).filter((c) => !codes.has(c)), [])
})
const F = (sev, code, source, detail) => `FINDING | ${sev} | ${code} | ${source} | ${detail}`
const KEYS = '== SSH AUTHORIZED KEYS (x)'
test('a known signal stays known when process and container numbers change', () => {
  const run = (pid, id, task) => parse(report(F('HIGH', 'PROC_TMP_EXE', `/proc/${pid}`, `x; pid=${pid} ppid=1 user=a exe=/tmp/a cmd=a`),
    F('MEDIUM', 'CONTAINER_HOST_ROOT', `docker inspect ${id}`, `container /agent.1.${task} (img) mounts the whole host filesystem`)))
  assert.deepEqual(compare(run(5, 'a'.repeat(12), 'x'.repeat(25)), run(77, 'b'.repeat(12), 'y'.repeat(25))).findings, [])
})
test('another program or path is new', () => {
  const run = (exe) => parse(report(F('HIGH', 'PROC_TMP_EXE', '/proc/5', `x; pid=5 ppid=1 user=a exe=${exe} cmd=a`)))
  assert.equal(compare(run('/tmp/a'), run('/tmp/b')).findings.length, 1)
})
test('a new SSH key stops CI, a new login address does not', () => {
  const old = parse(report(KEYS, '| /root/.ssh/authorized_keys #1 256 SHA256:aaa me (ED25519)'))
  const now = parse(report(KEYS, '| /root/.ssh/authorized_keys #1 256 SHA256:bbb x (ED25519)', '| /root/.ssh/authorized_keys #2 256 SHA256:aaa me (ED25519)', '== LOGINS', '| accepted: user=root from=192.0.2.1 method=publickey count=1'))
  const changes = compare(old, now)
  assert.equal(changes.logins.length, 1)
  assert.deepEqual(failures(now, 'MEDIUM', changes).length, 1)
  assert.match(failures(now, 'MEDIUM', changes)[0], /New SSH key.*bbb/)
  assert.deepEqual(failures(now, 'HIGH', changes), [])
})
test('levels, and a check without root never passes', () => {
  const r = parse(report(F('MEDIUM', 'SSH_RC', 'a', 'b')))
  assert.equal(failures(r, 'MEDIUM').length, 1)
  assert.equal(failures(r, 'HIGH').length, 0)
  assert.equal(failures(parse(report(F('LOW', 'NOT_ROOT', 'collector', 'x'))), 'HIGH').length, 1)
})
test('a missing or wrong baseline is an error, not a pass', () => {
  for (const file of ['/nonexistent.json', 'package.json', 'README.md']) assert.equal(cli('--baseline', file, 'a').status, 2)
  assert.equal(cli('--fail-on', 'all', 'a').status, 2)
})
test('explains the example host, closed ports and SSH errors', async () => {
  const r = cli('root@example.com')
  assert.equal(r.status, 2)
  assert.match(r.stderr, /only an example/)
  const s = net.createServer().listen(0, '127.0.0.1')
  await new Promise((done) => s.once('listening', done))
  const { port } = s.address()
  await new Promise((done) => s.close(done))
  assert.match(explain(await connects('127.0.0.1', port, 1000), 'h', port), /refused/)
  assert.match(explain('ETIMEDOUT', 'h', 22), /did not answer in 10 seconds/)
  assert.match(explain('ENOTFOUND', 'h', 22), /cannot find h/)
  assert.match(explainSsh('u@h: Permission denied (publickey).', 'u@h'), /login was refused/)
  assert.match(explainSsh('Host key verification failed.', 'u@h'), /not trusted yet/)
  assert.match(explainSsh('WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.', 'u@h'), /has changed/)
})
test('rejects option injection and extra hosts', () => {
  for (const args of [['-oProxyCommand=x'], ['a', 'b'], ['a;b'], ['--local', 'a'], ['--days', '1;id', 'a']]) assert.equal(cli(...args).status, 2, args.join(' '))
})
test('versions match', () => {
  const v = cli('--version').stdout.trim()
  assert.equal(JSON.parse(readFileSync('.claude-plugin/plugin.json')).version, v)
  assert.ok(collector.includes(`\nVERSION=${v}\n`))
  assert.ok(readFileSync('CHANGELOG.md', 'utf8').includes(`## ${v}\n`))
})
