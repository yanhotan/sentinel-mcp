import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { audit,sarif } from './policy.js'
import { setImmediate } from 'node:timers/promises'
delete process.env.SENTINEL_ROOT
delete process.env.SENTINEL_APPROVAL
const {tools} = await import('./tools.js')
const text = readFileSync('agent.policy','utf8')

test('all 32 policy combinations match their labels',()=>{
  const choices = [
    ['requireApproval=true','requireApproval=false'],
    ['isolateTenants=true','isolateTenants=false'],
    ['trustDocuments=false','trustDocuments=true'],
    ['credentialSource=environment','credentialSource=inline'],
    ['dependencySource=locked','dependencySource=floating']
  ]
  for(let mask=0;mask<32;mask++) {
    const lines = choices.map((pair,i)=>pair[(mask>>i)&1])
    const rows = audit(lines.join('\n'))
    assert.deepEqual(rows.map(f=>f.line),lines.flatMap((_,i)=>mask & (1<<i) ? [i+1] : []))
    assert.equal(sarif(rows).runs[0].results.length,rows.length)
  }
})
test('invalid, incomplete and duplicate policies fail closed',()=>{
  for(const value of [text+'\nsecret=private',text.trim()+'\nrequireApproval=true','']) {
    assert.throws(()=>audit(value))
  }
})
test('scope, cancellation and patch approval', async()=>{
  const call = (name,args)=>tools[name][2](args)
  assert.throws(()=>call('start_scan',{repo_id:'unknown'}))
  const repo = call('register_workspace')
  const first = call('start_scan',repo)
  call('cancel_scan',first)
  const job = call('start_scan',repo)
  await setImmediate()
  assert.throws(()=>call('list_findings',first))
  const {patch_id} = call('propose_patch',{...job,finding_id:'requireApproval'})
  assert.throws(()=>call('verify_patch',{patch_id,approval_id:patch_id}))
  process.env.SENTINEL_APPROVAL=patch_id
  assert.ok(call('verify_patch',{patch_id,approval_id:patch_id}).resolved)
  assert.deepEqual(call('register_workspace'),repo)
})
