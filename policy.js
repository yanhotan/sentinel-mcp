import { createHash } from 'node:crypto'
export const digest = text => createHash('sha256').update(text).digest('hex')

// Closed vocabulary keeps free-form repository content out of MCP responses.
const rules = {
  requireApproval:['true','false','high',862,'Require approval before a tool changes state.'],
  isolateTenants:['true','false','high',863,'Bind each record read to the active tenant.'],
  trustDocuments:['false','true','high',20,'Keep retrieved text separate from tool instructions.'],
  credentialSource:['environment','inline','high',798,'Resolve credentials outside the policy file.'],
  dependencySource:['locked','floating','medium',829,'Review and lock dependency versions.']
}

export function audit(text) {
  const seen = new Set(), findings = []
  const lines = text.trimEnd().split(/\r?\n/)
  for (const [i,line] of lines.entries()) {
    const [key,value,...extra] = line.split('=')
    if (!Object.hasOwn(rules,key) || seen.has(key) || extra.length) throw Error('invalid policy')
    seen.add(key)
    const [safe,unsafe,severity,cwe,action] = rules[key]
    if (value === safe) continue
    if (value !== unsafe) throw Error('invalid value')
    findings.push({finding_id:key, path:'agent.policy',line:i+1,severity,
      evidence:line, replacement:key+'='+safe, action,
      source:'https://cwe.mitre.org/data/definitions/'+cwe+'.html',
      confidence:'exact policy match', missing:'Runtime enforcement requires independent testing.'})
  }
  if (seen.size !== Object.keys(rules).length) throw Error('incomplete policy')
  return findings
}

export function sarif(findings,state='complete') {
  return {version:'2.1.0', runs:[{
    tool:{driver:{name:'Sentinel MCP',version:'0.2.0'}},
    invocations:[{executionSuccessful:state==='complete'}],
    results:findings.map(f=>({
      ruleId:f.finding_id, level:f.severity === 'high' ? 'error' : 'warning',
      message:{text:f.action}, locations:[{physicalLocation:{
        artifactLocation:{uri:f.path},region:{startLine:f.line}
      }}]
    }))
  }]}
}
