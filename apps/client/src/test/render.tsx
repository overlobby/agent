import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router'
import App from '../App.tsx'
import { bootstrap } from '../api/client.ts'
import { MOCK_TOKEN } from '../../mock/api.ts'

function LocationProbe() {
  const l = useLocation()
  return <output data-testid="location">{l.pathname}</output>
}

/** Renders the whole app at `path` with a token in place (as after `overlobby open`). */
export async function renderApp(path = '/', { token = true }: { token?: boolean } = {}) {
  if (token) sessionStorage.setItem('overlobby.token', MOCK_TOKEN)
  await bootstrap()
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 0 }, mutations: { retry: false } },
  })
  const user = userEvent.setup()
  const utils = render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <App />
        <LocationProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return { ...utils, user, queryClient }
}
