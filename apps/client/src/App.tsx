import { useLayoutEffect, useSyncExternalStore } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { getAccess, isBusy, LocalApiError, onNewToken, retryLink, subscribeAccess } from './api/client.ts'
import { useStatus } from './api/queries.ts'
import { Busy, Loading, NeedsLink, NoAnswer, Stopped } from './components/Gate.tsx'
import { Shell } from './components/Shell.tsx'
import { Boost } from './pages/Boost.tsx'
import { Connection } from './pages/Connection.tsx'
import { Game } from './pages/Game.tsx'
import { Overview } from './pages/Overview.tsx'
import { Servers } from './pages/Servers.tsx'
import { Settings } from './pages/Settings.tsx'
import { Setup } from './pages/Setup.tsx'

export default function App() {
  const access = useSyncExternalStore(subscribeAccess, getAccess)
  const qc = useQueryClient()
  // A new token: what is cached (an error, events) came from the session before.
  useLayoutEffect(() => onNewToken(() => void qc.resetQueries()), [qc])
  if (access === 'loading') return <Loading />
  if (access === 'ok') return <Live />
  if (access === 'no_answer') return <NoAnswer retry={() => void retryLink()} />
  return <NeedsLink access={access} />
}

/**
 * Overlobby answers: pairing until this computer has an account, then the app.
 * While it doesn't answer, that covers the window; what is under it stays as it
 * was (a half-typed bug report, an open form) until it is back.
 */
function Live() {
  const status = useStatus()
  const err = status.error instanceof LocalApiError ? status.error : null
  const down = !status.isError ? null : err?.code === 'stopped' ? <Stopped /> : isBusy(err) ? <Busy /> : <NoAnswer retry={() => void status.refetch()} />
  if (!status.data) return down ?? <Loading />
  const s = status.data
  return (
    <>
      {s.state === 'not_set_up' ? (
        <Setup />
      ) : (
        <Shell status={s} under={down !== null}>
          <Routes>
            <Route index element={<Overview status={s} />} />
            <Route path="games" element={<Servers status={s} />} />
            <Route path="games/:id" element={<Game status={s} />} />
            <Route path="connection" element={<Connection />} />
            {s.boost ? <Route path="boost" element={<Boost boost={s.boost} />} /> : null}
            <Route path="settings" element={<Settings status={s} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Shell>
      )}
      {down ? <div className="over">{down}</div> : null}
    </>
  )
}
