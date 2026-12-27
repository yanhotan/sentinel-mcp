import { head,check } from './worktree.js'
import { history } from './history.js'
import { repository } from './repository.js'
import { search } from './guidance.js'
import { readFileSync, realpathSync, lstatSync } from 'node:fs'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { audit, digest, sarif } from './policy.js'

const root = realpathSync(process.env.SENTINEL_ROOT || import.meta.dirname)
const scans = new Map(), patches = new Map()
const scanKey = {scan_id:null}, findingKey = {...scanKey,finding_id:null}
let store
const archive = ()=>store ??= history(digest(root))
const controllers = new Map()
function startRepository({repo_id,mode}) {
  if (repo_id !== digest(root) || !['full','diff'].includes(mode) || controllers.size || scans.size>=100) throw Error()
  const scan_id = randomUUID()
  const controller = new AbortController()
  controllers.set(scan_id,controller)
  const job = {state:'running'}
  scans.set(scan_id,job)
  repository(root,mode,controller.signal).then(result=>{
    if (!controller.signal.aborted) {
      archive().save(scan_id,result)
      Object.assign(job,result)
    }
  }).catch(()=>{
    if (!controller.signal.aborted) job.state='failed'
  }).finally(()=>controllers.delete(scan_id))
  return {scan_id}
}
function snapshot() {
  const path = join(root,'agent.policy')
  const stat = lstatSync(path)
  if (!stat.isFile() || stat.size > 4096 || realpathSync(path) !== path) throw Error('scope')
  return readFileSync(path,'utf8')
}
function scan(a) {
  const s = scans.get(a.scan_id) ?? archive().read(a.scan_id)
  if (!['partial','complete'].includes(s.state)) throw Error('unavailable')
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
  if (!f.replacement || f.path !== 'agent.policy') throw Error('manual review')
  const diff = ['--- a/agent.policy','+++ b/agent.policy',
    '@@ -'+f.line+',1 +'+f.line+',1 @@','-'+f.evidence,'+'+f.replacement,''].join('\n')
  const commit = process.env.SENTINEL_WORKTREE === '1' ? head(root) : null
  const patch_id = digest(JSON.stringify([root,commit,f.revision,diff]))
  patches.set(patch_id,{f,commit,expires:Date.now()+300000})
  return {patch_id,commit,diff,revision:f.revision}
}
function verify({patch_id,approval_id}) {
  const p = patches.get(patch_id)
  if (!p || Date.now() >= p.expires || patch_id !== approval_id ||
      process.env.SENTINEL_APPROVAL !== patch_id) throw Error('approval')
  const text = snapshot()
  if (digest(text) !== p.f.revision) throw Error('stale revision')
  patches.delete(patch_id)
  const before = audit(text)
  const after = p.commit ? check(root,p.commit,text,p.f) : audit(text.replace(p.f.evidence,p.f.replacement))
  return {resolved:before.length === after.length+1 && !after.some(f=>f.finding_id===p.f.finding_id),
    remaining:after.map(f=>f.finding_id), scope:p.commit?'detached worktree policy validation':'in-memory policy validation'}
}

export const tools = {
  register_workspace:['Identify the operator-selected directory',{},()=>({repo_id:digest(root),scope:'configured root'})],
  start_repository_scan:['Review committed files or changes from first parent',{repo_id:null,mode:['full','diff']},startRepository],
  scan_history:['Last 30 repository reports',{},()=>archive().list()],
  search_guidance:['Retrieve ranked CWE and OWASP guidance',{query:null},a=>search(a.query)],
  start_scan:['Check agent.policy',{repo_id:null},start],
  get_scan_status:['Poll a scan',scanKey,a=>({state:(scans.get(a.scan_id) ?? archive().read(a.scan_id)).state})],
  cancel_scan:['Cancel queued work',scanKey,a=>{
    const s = scans.get(a.scan_id)
    if (['running','queued'].includes(s.state)) {
      controllers.get(a.scan_id)?.abort()
      s.state = 'cancelled'
    }
    return {state:s.state}
  }],
  list_findings:['List normalized findings',scanKey,a=>structuredClone(scan(a).findings)],
  explain_finding:['Retrieve evidence, CWE and remediation',findingKey,explain],
  propose_patch:['Preview one policy change',findingKey,propose],
  verify_patch:['Recheck an approved policy edit',{patch_id:null,approval_id:null},verify],
  export_report:['Return a report inline',{...scanKey,format:['json','sarif']},a=>
    a.format === 'sarif' ? sarif(scan(a).findings,scan(a).state) : structuredClone(scan(a))]
}
