import { join, resolve } from 'node:path'

/** The repository root and the cargo output the agent spec runs. */
export const ROOT = resolve(import.meta.dirname, '../../..')
export const TARGET = resolve(process.env.CARGO_TARGET_DIR ?? join(ROOT, 'target/clientui'))
export const OVERLOBBY = join(TARGET, 'debug/overlobby')
export const FAKE_POP = join(TARGET, 'debug/examples/fake-pop')
