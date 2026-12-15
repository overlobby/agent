import './ui/tokens.css' // the colours; fonts and components are the desktop's own look
import './styles.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { QueryClientProvider } from '@tanstack/react-query'
import App from './App.tsx'
import { bootstrap } from './api/client.ts'
import { createQueryClient } from './api/queries.ts'
import { ErrorBoundary } from './components/ErrorBoundary.tsx'
import { applyTheme } from './theme.ts'

// The saved theme (Dark unless the host chose Light or Match device), before the first paint.
applyTheme()

const queryClient = createQueryClient()

// Shows "loading" while the link's one-time ticket is traded for the token
// (nothing asks the agent for data before that), then the app, or why not:
// the trade gives up after a few seconds without an answer.
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </QueryClientProvider>
    </ErrorBoundary>
  </StrictMode>,
)
// Also clears the fragment from the address bar.
void bootstrap()
