import assert from 'node:assert/strict'
import { repository,review } from './repository.js'
import { head,check } from './worktree.js'
import { readFileSync } from 'node:fs'
import { audit } from './policy.js'

const root = import.meta.dirname
const text = readFileSync('agent.policy','utf8')
const after = check(root,head(root),text,audit(text)[0])
assert.equal(after.length,1)
assert.equal(readFileSync('agent.policy','utf8'),text)
for (const mode of ['full','diff']) {
  const result = await repository(root,mode,new AbortController().signal)
  console.log({mode,raw:result.raw,unique:result.unique,errors:result.errors})
  assert.equal(result.state,'complete')
  if (mode === 'full') assert.ok(result.findings.some(f=>f.engine==='semgrep'))
}
// A labelled log-review benchmark. There are no live credentials in these files.
const files = new Map([
  ['event.js','export function show(value) { console.log(value) }'],
  ['event.py','def show(value):\n    print(value)'],
  ['clean.js','export function show(value) { return value }'],
  ['clean.py','def show(value):\n    return value']
])
const run = await review({revision:head(root),files,skipped:0},'full',new AbortController().signal)
assert.equal(run.state,'complete')
const hits = run.findings.map(f=>f.path).sort()
console.log({labelledFiles:files.size,raw:run.raw,unique:run.unique,hits})
assert.deepEqual(hits,['event.js','event.py'])
