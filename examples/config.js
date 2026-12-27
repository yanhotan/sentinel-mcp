import { resolve } from 'node:path'

const root = resolve(import.meta.dirname, '..')
const server = {
  command: process.execPath,
  args: [resolve(root, 'server.js')],
  env: { SENTINEL_ROOT: root }
}
console.log(JSON.stringify({ mcpServers: { sentinel: server } }, null, 2))
