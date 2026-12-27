import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { mkdtemp, mkdir, writeFile, rm, readFile, copyFile } from 'node:fs/promises'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { normalize } from './guidance.js'

const execute = promisify(execFile)
const limit = {timeout:30000,maxBuffer:4*1024*1024,windowsHide:true}
const allowed = /^[a-zA-Z0-9_.@+ -]+(?:\/[a-zA-Z0-9_.@+ -]+)*$/

export async function collect(mode,git) {
  const revision = (await git('rev-parse','--verify','HEAD^{commit}')).trim()
  if (!/^[a-f0-9]{40,64}$/.test(revision)) throw Error('revision')
  if (!['diff','full'].includes(mode)) throw Error('mode')
  const changed = mode === 'diff' ? new Set((await git('diff','--no-ext-diff','--name-only','-z',
    revision+'^',revision,'--')).split('\0')) : null
  const files = new Map()
  let bytes = 0, skipped = 0
  const entries = await git('ls-tree','-r','-z',revision)
  for (const entry of entries.split('\0').filter(Boolean)) {
    const [meta,path,...extra] = entry.split('\t')
    if (changed && !changed.has(path)) continue
    const [mode,type,oid] = meta.split(' ')
    if (!path || extra.length || !allowed.test(path) || path.split('/').some(x=>
        ['.','..','.git'].includes(x.toLowerCase()) || /[ .]$/.test(x)) ||
        !['100644','100755'].includes(mode) || type !== 'blob' || !/^[a-f0-9]{40,64}$/.test(oid) ||
        !/\.(?:[cm]?[jt]sx?|py|json|ya?ml|lock|toml|txt|policy)$/.test(path)) {
      skipped++
      continue
    }
    if (files.size >= 250) throw Error('budget')
    const text = await git('cat-file','blob',oid)
    if (Buffer.byteLength(text)>262144 || text.includes('\0')) { skipped++; continue }
    bytes += Buffer.byteLength(text)
    if (bytes > 8*1024*1024) throw Error('budget')
    files.set(path,text)
  }
  return {revision,files,skipped}
}

const adapters = {
  semgrep:['--entrypoint','semgrep','semgrep/semgrep:1.125.0','scan','--config=/rules.yml',
    '--metrics=off','--disable-version-check','--no-git-ignore','--json','/src'],
  gitleaks:['zricethezav/gitleaks:v8.24.2','dir','/src','--redact=100','--no-banner',
    '--exit-code=0','--report-format=json','--report-path=-']
}
async function docker(engine,dir,signal) {
  const args = ['run','--rm','--pull=never','--network=none','--read-only','--user=65534:65534',
    '--cap-drop=ALL','--security-opt=no-new-privileges','--memory=768m','--cpus=1','--pids-limit=96',
    '--tmpfs=/tmp:rw,noexec,nosuid,size=96m','-e','HOME=/tmp','-w','/tmp',
    '-v',join(dir,'src')+':/src:ro','-v',join(dir,'rules.yml')+':/rules.yml:ro',...adapters[engine]]
  const {stdout} = await execute('docker',args,{...limit,signal})
  return JSON.parse(stdout)
}

export async function review(snapshot,mode,signal,runner=docker) {
  const {revision,files,skipped} = snapshot
  const dir = await mkdtemp(join(tmpdir(),'sentinel-'))
  const findings = [], errors = []
  let raw = 0
  try {
    await mkdir(join(dir,'src'))
    await copyFile(join(import.meta.dirname,'rules.yml'),join(dir,'rules.yml'))
    for (const [path,text] of files) {
      const file = join(dir,'src',path)
      await mkdir(dirname(file),{recursive:true})
      await writeFile(file,text,{flag:'wx'})
    }
    const engines = Object.keys(adapters)
    if (process.env.SENTINEL_TRIVY) engines.push('trivy')
    for (const engine of engines) {
      signal.throwIfAborted()
      try {
        let data
        if (engine === 'trivy') {
          const report = JSON.parse(await readFile(process.env.SENTINEL_TRIVY,'utf8'))
          if (report.revision !== revision) throw Error('revision')
          data = report
        } else data = await runner(engine,dir,signal)
        const result = normalize({[engine]:data},files)
        raw += result.raw
        findings.push(...result.findings)
      } catch { errors.push(engine) }
    }
    if (!files.size) errors.push('no-supported-files')
    if (findings.length>100) errors.push('truncated')
    return {state:errors.length?'partial':'complete',revision,mode,errors,files:files.size,
      skipped,raw,unique:findings.length,findings:findings.slice(0,100)}
  } finally { await rm(dir,{recursive:true,force:true}) }
}

export async function repository(root,mode,signal) {
  const bounded = AbortSignal.any([signal,AbortSignal.timeout(120000)])
  const git = async (...args)=>(await execute('git',['--no-replace-objects','-C',root,...args],
    {...limit,signal:bounded})).stdout
  if ((await git('rev-parse','--show-prefix')).trim()) throw Error('select repository root')
  return review(await collect(mode,git),mode,bounded)
}
