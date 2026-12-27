import { history } from './history.js'
import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

test('reports survive restart and are scoped',()=>{
  const dir = mkdtempSync(join(tmpdir(),'history-'))
  const path = join(dir,'test.db')
  const first = history('a',path)
  first.save('one',{state:'complete'})
  first.close()
  const second = history('a',path), other = history('b',path)
  assert.equal(second.list().length,1)
  assert.equal(second.read('one').state,'complete')
  assert.throws(()=>other.read('one'))
  second.close()
  other.close()
  rmSync(dir,{recursive:true})
})
