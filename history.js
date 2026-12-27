import { DatabaseSync } from 'node:sqlite'
import { mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export function history(scope, filename = process.env.SENTINEL_DB) {
  if (!filename) {
    const dir = join(homedir(), '.sentinel-mcp')
    mkdirSync(dir,{recursive:true,mode:0o700})
    filename = join(dir,'history.db')
  }
  const db = new DatabaseSync(filename)
  db.exec('PRAGMA busy_timeout=2000; CREATE TABLE IF NOT EXISTS reports (scope TEXT, id TEXT, stamp INTEGER, data TEXT, PRIMARY KEY(scope,id))')
  return {
    save(id, report) {
      db.prepare('INSERT INTO reports VALUES (?,?,?,?)').run(scope,id,Date.now(),JSON.stringify(report))
    },
    list() {
      return db.prepare("SELECT id, stamp, json_extract(data,'$.state') AS state FROM reports WHERE scope=? ORDER BY stamp DESC LIMIT 30").all(scope)
    },
    read(id) {
      const row = db.prepare('SELECT data FROM reports WHERE scope=? AND id=?').get(scope,id)
      if (!row) throw Error('unknown report')
      return JSON.parse(row.data)
    },
    close:()=>db.close()
  }
}
