import test from 'node:test'
import assert from 'node:assert/strict'
import { collect, review } from './repository.js'
import { normalize,search } from './guidance.js'

const oid = 'a'.repeat(40)
const text = 'function show(value) {\n console.log(value)\n}'
const files = new Map([['src/app.js',text]])
const row = {check_id:'review-console',start:{line:2},path:'/src/src/app.js',extra:{message:'PRIVATE'}}
const semgrep = {results:[row,row],errors:[]}
const gitleaks = [{File:'src/app.js',StartLine:1,RuleID:'example',Secret:'PRIVATE'}]

test('validate evidence, collapse duplicates and drop raw scanner output',()=>{
  const r = normalize({semgrep,gitleaks,trivy:{Results:[{Target:'src/app.js',
    Vulnerabilities:[{VulnerabilityID:'example',PkgName:'sample'}]}]}},files)
  assert.equal(r.raw,4)
  assert.equal(r.findings.length,3)
  assert.equal(r.findings[0].context.kind,'FunctionDeclaration')
  assert.equal(search('CWE-532')[0].id,'CWE-532')
  assert.ok(!JSON.stringify(r).includes('PRIVATE'))
  for (const change of [{path:'../outside'},{start:{line:20}}])
    assert.throws(()=>normalize({semgrep:{results:[{...row,...change}]}},files))
})
test('diff excludes unchanged files and symlinks',async()=>{
  const git = async cmd=>({
    'rev-parse':oid,diff:'src/app.js\0link.js\0',
    'ls-tree':['100644 blob '+oid+'\tsrc/app.js','120000 blob '+oid+'\tlink.js',
      '100644 blob '+oid+'\tother.js'].join('\0'),'cat-file':text
  })[cmd]
  assert.deepEqual((await collect('diff',git)).files,files)
  assert.equal((await collect('full',git)).files.size,2)
})
test('missing engine produces partial evidence',async()=>{
  const r = await review({files,revision:oid},'full',new AbortController().signal,async engine=>{
    if(engine==='semgrep') return semgrep
    throw Error()
  })
  assert.equal(r.state,'partial')
  assert.deepEqual(r.errors,['gitleaks'])
  assert.equal(r.findings.length,1)
})
