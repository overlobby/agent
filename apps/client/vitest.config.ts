import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'
import { FLAGS_ALIAS } from './vite.config.ts'

export default defineConfig({
  plugins: [react()],
  resolve: { alias: FLAGS_ALIAS },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}', 'mock/**/*.test.ts'],
    setupFiles: ['./src/test/setup.ts'],
  },
})
