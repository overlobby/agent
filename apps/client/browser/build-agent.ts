// Builds the Overlobby binary (embedding the app just built into dist/) and
// the fake PoP the agent spec talks to. Run by `pnpm test:agent`.
import { spawnSync } from 'node:child_process'
import { ROOT, TARGET } from './agent-paths.ts'

const r = spawnSync('cargo', ['build', '-p', 'overlobby-agent', '--bin', 'overlobby', '--example', 'fake-pop'], {
  cwd: ROOT,
  stdio: 'inherit',
  env: { ...process.env, CARGO_TARGET_DIR: TARGET },
})
process.exit(r.status ?? 1)
