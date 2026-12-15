import { defineConfig, devices } from '@playwright/test'
import { MOCK_PORT } from './browser/fixtures.ts'

// Real-browser tests.
//  screens: the built app (dist/) against the mock local server, with the
//           agent's security headers. `pnpm test:browser`.
//  agent:   the real Overlobby binary, with the app embedded, serving a real
//           browser. `pnpm test:agent` (builds the binary first).
const agentOnly = process.argv.includes('--project=agent')

export default defineConfig({
  testDir: './browser',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  forbidOnly: true,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list']],
  outputDir: './node_modules/.tmp/browser-results',
  use: {
    ...devices['Desktop Chrome'],
    viewport: { width: 1280, height: 800 },
    // Dark first; screens.spec.ts also checks the light theme.
    colorScheme: 'dark',
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'screens',
      testMatch: ['screens.spec.ts', 'keyboard.spec.ts'],
      use: { baseURL: `http://127.0.0.1:${MOCK_PORT}` },
    },
    { name: 'agent', testMatch: 'agent.spec.ts' },
  ],
  // The agent project runs the real binary and needs no mock server.
  webServer: agentOnly
    ? undefined
    : {
        command: `node mock/server.ts --port ${MOCK_PORT}`,
        url: `http://127.0.0.1:${MOCK_PORT}/favicon.svg`,
        reuseExistingServer: false,
        stdout: 'ignore',
      },
})
