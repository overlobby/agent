import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, beforeEach, vi } from 'vitest'
import { resetClient } from '../api/client.ts'
import { installMockFetch } from './mock-fetch.ts'

beforeEach(() => {
  installMockFetch()
})

afterEach(() => {
  cleanup()
  resetClient()
  sessionStorage.clear()
  localStorage.clear()
  vi.useRealTimers()
})
