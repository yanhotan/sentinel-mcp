#!/usr/bin/env node
import { createInterface } from 'node:readline'
import { realpathSync } from 'node:fs'
const main = process.argv[1] && realpathSync(process.argv[1]) === import.meta.filename
if (main && process.argv[2] === '--demo') {
  await import('./demo.js')
  process.exitCode = 0
}
const { tools } = await import('./tools.js')

const definitions = Object.entries(tools).map(([name, [description, fields]]) => ({
  name, description,
  inputSchema: {
    type: 'object', additionalProperties: false,
    properties: Object.fromEntries(Object.entries(fields).map(([key, values]) =>
      [key, values ? { type: 'string', enum: values } : { type: 'string', minLength: 1, maxLength: 128 }])),
    required: Object.keys(fields)
  }
}))

export function dispatch(method, params) {
  if (method === 'initialize') return {
    protocolVersion: ['2025-06-18','2025-03-26','2024-11-05'].includes(params?.protocolVersion)
      ? params.protocolVersion : '2025-06-18',
    capabilities: { tools: {} }, serverInfo: { name: 'sentinel-mcp', version: '0.2.0' }
  }
  if (method === 'ping') return {}
  if (method === 'tools/list') return { tools: definitions }
  if (method !== 'tools/call') throw -32601
  const spec = definitions.find(t => t.name === params?.name)?.inputSchema
  const args = params?.arguments ?? {}
  if (!spec || typeof args !== 'object' || Array.isArray(args) ||
      Object.keys(args).length !== spec.required.length ||
      spec.required.some(k => typeof args[k] !== 'string' || !args[k].length ||
        args[k].length > 128 || (spec.properties[k].enum && !spec.properties[k].enum.includes(args[k]))))
    throw -32602
  try {
    const data = tools[params.name][2](args)
    return { content: [{ type: 'text', text: JSON.stringify(data) }] }
  } catch {
    return { isError: true, content: [{ type: 'text', text: 'Check scope, input, state and operator approval.' }] }
  }
}

if (main && process.argv[2] !== '--demo') for await (const line of createInterface({ input: process.stdin })) {
  let id = null
  try {
    const req = JSON.parse(line)
    if (req?.jsonrpc !== '2.0' || typeof req.method !== 'string') throw -32600
    if (!Object.hasOwn(req, 'id')) continue
    id = req.id
    console.log(JSON.stringify({ jsonrpc: '2.0', id, result: dispatch(req.method, req.params) }))
  } catch (e) {
    console.log(JSON.stringify({ jsonrpc: '2.0', id, error: {
      code: typeof e === 'number' ? e : -32700, message: 'Invalid request'
    } }))
  }
}
