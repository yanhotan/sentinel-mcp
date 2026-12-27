import test from 'node:test'
import assert from 'node:assert/strict'
import { dispatch } from './server.js'

test('MCP discovery and argument validation', () => {
  assert.equal(dispatch('initialize',{}).serverInfo.name,'sentinel-mcp')
  const {tools} = dispatch('tools/list')
  assert.ok(tools.length >= 9)
  assert.throws(()=>dispatch('tools/call',{name:tools[0].name,arguments:{shell:'no'}}))
})
