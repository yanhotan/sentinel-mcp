import { execFileSync } from 'node:child_process'
import { mkdtempSync,rmSync,writeFileSync,readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { audit } from './policy.js'

function git(root,...args) {
  return execFileSync('git',['-C',root,'-c','core.hooksPath='+(process.platform==='win32'?'NUL':'/dev/null'),
    ...args],{encoding:'utf8',windowsHide:true,timeout:10000,maxBuffer:16384,stdio:['ignore','pipe','pipe']})
}
export function head(root) {
  const revision = git(root,'rev-parse','--verify','HEAD^{commit}').trim()
  if (!/^[0-9a-f]{40,64}$/.test(revision)) throw Error('commit')
  return revision
}
export function check(root,revision,text,f) {
  const committed = git(root,'show',revision+':agent.policy')
  if (head(root)!==revision || committed.replaceAll('\r\n','\n') !== text.replaceAll('\r\n','\n'))
    throw Error('dirty policy')
  const dir = mkdtempSync(join(tmpdir(),'sentinel-verify-'))
  const tree = join(dir,'tree')
  let added = false
  try {
    git(root,'worktree','add','--detach','--no-checkout',tree,revision)
    added = true
    const path = join(tree,'agent.policy')
    writeFileSync(path,text.replace(f.evidence,f.replacement),{flag:'wx'})
    return audit(readFileSync(path,'utf8'))
  } finally {
    if (added) git(root,'worktree','remove','--force',tree)
    rmSync(dir,{recursive:true})
  }
}
