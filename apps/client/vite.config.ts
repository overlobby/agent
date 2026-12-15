import { createRequire } from 'node:module'
import { dirname } from 'node:path'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'
import { MOCK_TICKET, MockAgent } from './mock/api.ts'

/** The flags' package, by its name: src/places.ts globs its files. */
export const FLAGS_ALIAS = { 'circle-flags': dirname(createRequire(import.meta.url).resolve('circle-flags/package.json')) }

const DEV_PORT = 5181

/**
 * `pnpm dev` serves the mock local API on the dev server itself, so the
 * app runs without Overlobby. Open http://localhost:5181/#ticket=<MOCK_TICKET>
 * once; `POST /__mock/ticket` gives another.
 * Never part of a build.
 */
function mockLocalApi(): Plugin {
  return {
    name: 'overlobby-mock-local-api',
    apply: 'serve',
    configureServer(server) {
      const agent = new MockAgent('not_set_up')
      agent.hosts = [`localhost:${DEV_PORT}`, `127.0.0.1:${DEV_PORT}`]
      agent.ownPort = DEV_PORT
      agent.autoApproveAfter = 4
      server.middlewares.use((req, res, next) => {
        const url = req.url ?? '/'
        if (!url.startsWith('/local/') && !url.startsWith('/__mock/')) return next()
        const chunks: Buffer[] = []
        req.on('data', (c: Buffer) => chunks.push(c))
        req.on('end', () => {
          const headers: Record<string, string | undefined> = {}
          for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(',') : v
          const r = agent.handle({ method: req.method ?? 'GET', path: url, headers, body: Buffer.concat(chunks).toString('utf8') })
          if (r.dropped) return void req.socket.destroy()
          if (r.hang) return
          res.statusCode = r.status
          res.setHeader('content-type', 'application/json')
          res.setHeader('cache-control', 'no-store')
          res.end(r.status === 204 ? undefined : JSON.stringify(r.body))
        })
      })
      server.httpServer?.once('listening', () => {
        setTimeout(() => {
          console.log(`  mock overlobby: http://localhost:${DEV_PORT}/#ticket=${MOCK_TICKET}`)
          console.log(`  the link works once; another: curl -XPOST localhost:${DEV_PORT}/__mock/ticket`)
        }, 50)
      })
    },
  }
}

export default defineConfig({
  plugins: [react(), mockLocalApi()],
  resolve: { alias: FLAGS_ALIAS },
  server: { port: DEV_PORT, strictPort: true, host: 'localhost' },
  build: {
    // The agent embeds dist/; no source maps in the binary.
    sourcemap: false,
    // Everything as files: the agent's CSP allows no inline data except images.
    assetsInlineLimit: 0,
  },
})
