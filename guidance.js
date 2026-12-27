import { parse } from 'acorn'
import { digest } from './policy.js'

const entries = [
  [1395,'Dependencies','Review the package advisory and verify a supported update.','A06'],
  [532,'Logging','Keep credentials and personal data out of logs.','A09'],
  [798,'Secrets','Remove embedded credentials and rotate exposed values.','A07'],
  [829,'Dependencies','Lock dependency versions and review upstream changes.','A06'],
  [862,'Authorization','Check permissions before every state change.','A01'],
  [20,'Input validation','Validate tool inputs against a closed schema.','A03']
].map(([id,title,action,category])=>({
  id:'CWE-'+id,title,action,category,
  source:'https://cwe.mitre.org/data/definitions/'+id+'.html',
  owasp:'https://owasp.org/Top10/2021/',revision:'2026-12-28'
}))

export function search(query) {
  const exact = entries.find(e=>e.id === query.trim().toUpperCase())
  if (exact) return [{...exact,score:1}]
  const terms = query.toLowerCase().match(/[a-z0-9]+/g) ?? []
  return entries.map(e=>{
    const tokens = [e.id,e.title,e.action,e.category].join(' ').toLowerCase().split(/[^a-z0-9]+/)
    return {...e,score:terms.reduce((n,t)=>n+Number(tokens.includes(t)),0)}
  }).filter(e=>e.score).sort((a,b)=>b.score-a.score).slice(0,3)
}

export function context(text,line) {
  try {
    const tree = parse(text,{ecmaVersion:'latest',sourceType:'module',locations:true})
    const stack = [tree]
    let best
    while (stack.length) {
      const node = stack.pop()
      if (!node?.loc || node.loc.start.line > line || node.loc.end.line < line) continue
      if (/Function/.test(node.type)) best = {kind:node.type,from:node.loc.start.line,to:node.loc.end.line}
      for (const child of Object.values(node)) {
        if (Array.isArray(child)) for (const sub of child) stack.push(sub)
        else if (child?.type) stack.push(child)
      }
    }
    return best ?? {kind:'module'}
  } catch { return {kind:'unavailable'} }
}

export function normalize(reports,files) {
  const rows = new Map()
  let raw = 0
  function add(engine,filename,line,rule,cwe,severity) {
    const path = filename.replace(/^(?:\/src\/|\.\/)/,'')
    const text = files.get(path)
    if (typeof text !== 'string' || !Number.isSafeInteger(line) || line < 1 ||
        line > text.split('\n').length || typeof rule !== 'string' || !rule) throw Error('invalid evidence')
    const finding_id = digest(JSON.stringify([engine,rule,path,line]))
    raw++
    if (rows.has(finding_id)) return
    const guidance = search('CWE-'+cwe).find(g=>g.id === 'CWE-'+cwe)
    rows.set(finding_id,{finding_id,engine,path,line,severity,
      evidence:engine+' report at validated location',confidence:'scanner signal',
      action:guidance?.action ?? 'Review this result in the original scanner report.',
      guidance,context:/\.[cm]?js$/.test(path) ? context(text,line) : undefined})
  }
  for (const [engine,data] of Object.entries(reports)) {
    if (engine === 'semgrep') {
      if (!Array.isArray(data.results) || data.errors?.length) throw Error('partial Semgrep report')
      for (const r of data.results) add(engine,r.path,r.start.line,r.check_id,
        /review-(console|python-log)$/.test(r.check_id) ? 532 : null,r.extra?.severity === 'ERROR'?'high':'medium')
    } else if (engine === 'gitleaks' && Array.isArray(data)) {
      for (const r of data) add(engine,r.File,r.StartLine,r.RuleID,798,'high')
    } else if (engine === 'trivy' && Array.isArray(data.Results)) {
      for (const group of data.Results) for (const r of group.Vulnerabilities ?? [])
        add(engine,group.Target,r.PkgPathLine ?? 1,r.VulnerabilityID+'|'+r.PkgName,1395,
          ['HIGH','CRITICAL'].includes(r.Severity)?'high':'medium')
    } else throw Error('unsupported report')
  }
  return {raw,findings:[...rows.values()]}
}
