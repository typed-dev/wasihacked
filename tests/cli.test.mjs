import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { CODES, parse, render } from '../bin/wasihacked.mjs'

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
test('rejects option injection and extra hosts', () => {
  for (const args of [['-oProxyCommand=x'], ['a', 'b'], ['a;b'], ['--local', 'a'], ['--days', '1;id', 'a']]) assert.equal(cli(...args).status, 2, args.join(' '))
})
test('versions match', () => {
  const v = cli('--version').stdout.trim()
  assert.equal(JSON.parse(readFileSync('.claude-plugin/plugin.json')).version, v)
  assert.ok(collector.includes(`\nVERSION=${v}\n`))
  assert.ok(readFileSync('CHANGELOG.md', 'utf8').includes(`## ${v}\n`))
})
