import { setImmediate } from 'node:timers/promises'
import assert from 'node:assert/strict'
delete process.env.SENTINEL_ROOT
const { tools } = await import('./tools.js')
const call = (name,args)=>tools[name][2](args)
const repo = call('register_workspace')
const job = call('start_scan',repo)
await setImmediate()
const rows = call('list_findings',job)
assert.equal(rows.length,2)
const patch = call('propose_patch',{...job,finding_id:'requireApproval'})
console.log(patch.diff)
process.env.SENTINEL_APPROVAL = patch.patch_id
const result = call('verify_patch',{patch_id:patch.patch_id,approval_id:patch.patch_id})
assert.ok(result.resolved)
assert.deepEqual(call('register_workspace'),repo)
console.log(result)
