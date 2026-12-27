import { readFileSync, realpathSync, lstatSync } from 'node:fs'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { audit, digest, sarif } from './policy.js'

const root = realpathSync(process.env.SENTINEL_ROOT || import.meta.dirname)
const scans = new Map(), patches = new Map()
const scanKey = {scan_id:null}, findingKey = {...scanKey,finding_id:null}
function snapshot() {
  const path = join(root,'agent.policy')
  const stat = lstatSync(path)
  if (!stat.isFile() || stat.size > 4096 || realpathSync(path) !== path) throw Error('scope')
  return readFileSync(path,'utf8')
}
function scan(a) {
  const s = scans.get(a.scan_id)
  if (!s || s.state !== 'complete') throw Error('unavailable')
  return s
}
function explain(a) {
  const f = scan(a).findings.find(r=>r.finding_id === a.finding_id)
  if (!f) throw Error('unknown evidence')
  return {...f,revision:scan(a).revision}
}
function start({repo_id}) {
  const text = snapshot()
  if (repo_id !== digest(root) || scans.size >= 100) throw Error('scope')
  const scan_id = randomUUID()
  const s = {state:'queued',revision:digest(text)}
  scans.set(scan_id,s)
  setImmediate(()=>{
    if (s.state !== 'queued') return
    try {
      s.findings = audit(text)
      s.state = 'complete'
    } catch { s.state = 'invalid-policy' }
  })
  return {scan_id}
}
function propose(a) {
  const f = explain(a)
  const diff = ['--- a/agent.policy','+++ b/agent.policy',
    '@@ -'+f.line+',1 +'+f.line+',1 @@','-'+f.evidence,'+'+f.replacement,''].join('\n')
  const patch_id = digest(JSON.stringify([root,f.revision,diff]))
  patches.set(patch_id,{f,expires:Date.now()+300000})
  return {patch_id,diff,revision:f.revision}
}
function verify({patch_id,approval_id}) {
  const p = patches.get(patch_id)
  if (!p || Date.now() >= p.expires || patch_id !== approval_id ||
      process.env.SENTINEL_APPROVAL !== patch_id) throw Error('approval')
  const text = snapshot()
  if (digest(text) !== p.f.revision) throw Error('stale revision')
  patches.delete(patch_id)
  const before = audit(text)
  const after = audit(text.replace(p.f.evidence,p.f.replacement))
  return {resolved:before.length === after.length+1 && !after.some(f=>f.finding_id===p.f.finding_id),
    remaining:after.map(f=>f.finding_id), scope:'in-memory policy validation'}
}

export const tools = {
  register_workspace:['Identify the operator-selected directory',{},()=>({repo_id:digest(root),revision:digest(snapshot())})],
  start_scan:['Check agent.policy',{repo_id:null},start],
  get_scan_status:['Poll a scan',scanKey,a=>({state:scans.get(a.scan_id).state})],
  cancel_scan:['Cancel queued work',scanKey,a=>{
    const s = scans.get(a.scan_id)
    if (s.state === 'queued') s.state = 'cancelled'
    return {state:s.state}
  }],
  list_findings:['List policy mismatches',scanKey,a=>structuredClone(scan(a).findings)],
  explain_finding:['Retrieve evidence, CWE and remediation',findingKey,explain],
  propose_patch:['Preview one policy change',findingKey,propose],
  verify_patch:['Recheck a preapproved change in memory',{patch_id:null,approval_id:null},verify],
  export_report:['Return a report inline',{...scanKey,format:['json','sarif']},a=>
    a.format === 'sarif' ? sarif(scan(a).findings) : structuredClone(scan(a))]
}
