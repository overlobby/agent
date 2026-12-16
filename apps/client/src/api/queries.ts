import { QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, LocalApiError, post } from './client.ts'
import type { Boost, Claim, Connections, Doctor, Events, Games, LocationChoice, PlayerHistory, Port, ProxyVersion, Server, Status, Update } from './types.ts'

/** How often live screens ask the agent for news. Polling, not SSE: an
 * EventSource cannot send the Authorization header, and the token must
 * never go in a URL. */
export const LIVE_MS = 2000

export function createQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Errors are shown at once; the next poll tries again.
        retry: false,
        refetchOnWindowFocus: true,
        staleTime: 1000,
      },
      mutations: { retry: false },
    },
  })
}

export const keys = {
  status: ['status'] as const,
  servers: ['servers'] as const,
  history: ['history'] as const,
  connections: ['connections'] as const,
  games: ['games'] as const,
  website: ['website'] as const,
  events: ['events'] as const,
  doctor: ['doctor'] as const,
  claim: ['claim'] as const,
}

const live = { refetchInterval: LIVE_MS, refetchIntervalInBackground: false }

export const useStatus = () => useQuery({ queryKey: keys.status, queryFn: ({ signal }) => get<Status>('/local/v1/status', signal), ...live })

export const useServers = () =>
  useQuery({
    queryKey: keys.servers,
    queryFn: async ({ signal }) => (await get<{ servers: Server[] }>('/local/v1/servers', signal)).servers,
    ...live,
  })

/** Sends a game's players to another port on this computer, or those of one of its extra ports. */
export function useSetPort() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { id: string; port: number; extra?: string }) => post<{ id: string }>('/local/v1/servers/port', v),
    onSuccess: () => {
      // Its checks looked at the old port.
      void qc.invalidateQueries({ queryKey: keys.doctor })
      return qc.invalidateQueries({ queryKey: keys.servers })
    },
  })
}

/** Who played a game lately: the last `limit` visits. */
export const usePlayerHistory = (id: string, limit: number) =>
  useQuery({
    queryKey: [...keys.history, id, limit],
    queryFn: ({ signal }) => get<PlayerHistory>(`/local/v1/servers/players?id=${encodeURIComponent(id)}&limit=${limit}`, signal),
    refetchInterval: 10_000,
    refetchIntervalInBackground: false,
    placeholderData: (prev, q) => (q?.queryKey[1] === id ? prev : undefined),
  })

/** Boost on or off, or the location it uses (null: the best one for each game). */
export function useSetBoost() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { on: boolean } | { location: number | null }) => post<Boost>('/local/v1/boost', v),
    onSuccess: async (boost) => {
      // A poll that left before the change would put the switch back.
      await qc.cancelQueries({ queryKey: keys.status })
      qc.setQueryData<Status>(keys.status, (s) => s && { ...s, boost })
    },
  })
}

/** Whether updates install by themselves, install this one now, or look for one. */
export function useUpdate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { auto: boolean } | { install: true } | { check: true }) => post<Update>('/local/v1/update', v),
    onSuccess: async (update) => {
      await qc.cancelQueries({ queryKey: keys.status })
      qc.setQueryData<Status>(keys.status, (s) => s && { ...s, update })
    },
  })
}

/** Which PROXY protocol header a game's server gets for TCP or UDP. */
export function useSetProxy() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { id: string; protocol: Port['protocol']; version: ProxyVersion }) =>
      post('/local/v1/servers/proxy-protocol', { id: v.id, [v.protocol]: v.version }),
    onSuccess: () => qc.invalidateQueries({ queryKey: keys.servers }),
  })
}

/** Which locations this computer uses. */
export function useChooseLocations() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (to: LocationChoice) => post<LocationChoice>('/local/v1/locations', to),
    onSuccess: async (choice) => {
      await qc.cancelQueries({ queryKey: keys.connections })
      qc.setQueryData<Connections>(keys.connections, (c) => c && { ...c, choice })
      return qc.invalidateQueries({ queryKey: keys.connections })
    },
  })
}

/** The agent runs its checks, then sends the report with 30 seconds to spare (crates/agent/src/local/server.rs). */
const REPORT_MS = 60_000
/** Each game's check may wait 2 seconds for its server. */
const DOCTOR_MS = 30_000

/** Sends a bug report. The agent runs its checks first, so this takes a few seconds. */
export const useReportBug = () => useMutation({ mutationFn: (v: { message: string; page: string }) => post<{ id: number }>('/local/v1/bug-report', v, REPORT_MS) })

export const useConnections = () =>
  useQuery({
    queryKey: keys.connections,
    queryFn: ({ signal }) => get<Connections>('/local/v1/connections', signal),
    ...live,
    // Testing the locations takes about two seconds: fast enough to watch the pings come in.
    refetchInterval: (q) => (q.state.data?.locations.some((l) => l.state === 'measuring') ? 400 : LIVE_MS),
  })

/** Each answer looks at which ports are open on this computer, so it is asked for less often. One interval for every screen. */
export const useGames = () =>
  useQuery({ queryKey: keys.games, queryFn: ({ signal }) => get<Games>('/local/v1/games', signal), refetchInterval: 15_000, refetchIntervalInBackground: false })

/** Whether our website answers this computer. With no location in reach, that tells a blocked network from no internet. */
export const useWebsite = (enabled: boolean) =>
  useQuery({ queryKey: keys.website, queryFn: async ({ signal }) => (await get<{ reachable: boolean }>('/local/v1/website', signal)).reachable, refetchInterval: 15_000, enabled })

/** The agent keeps this many. */
const EVENTS_KEPT = 200

/** Only the events since the last poll are asked for, and added to those already here. */
export function useEvents() {
  const qc = useQueryClient()
  return useQuery({
    queryKey: keys.events,
    queryFn: async ({ signal }) => {
      // The cache is emptied when a new token comes in (App.tsx), so these are from this run of the host app.
      const had = qc.getQueryData<Events>(keys.events)
      const got = await get<Events>(`/local/v1/events?after=${had?.last_seq ?? 0}`, signal)
      if (!had) return got
      // Its numbers went back: the host app restarted, so start again.
      if (got.last_seq < had.last_seq) return get<Events>('/local/v1/events', signal)
      // Each once, in order, whatever the answer holds.
      const news = got.events.filter((e) => e.seq > had.last_seq)
      return { events: [...had.events, ...news].slice(-EVENTS_KEPT), last_seq: got.last_seq }
    },
    ...live,
  })
}

/** The checks take a few seconds; they run when the screen opens (or `enabled` turns true) and on demand. */
export const useDoctor = (enabled = true) =>
  useQuery({ queryKey: keys.doctor, queryFn: ({ signal }) => get<Doctor>('/local/v1/doctor', signal, DOCTOR_MS), staleTime: 0, refetchOnWindowFocus: false, enabled })

export const useClaim = () =>
  useQuery({
    queryKey: keys.claim,
    queryFn: ({ signal }) => get<Claim>('/local/v1/claim', signal),
    refetchInterval: (q) => (q.state.data && ['starting', 'waiting'].includes(q.state.data.state) ? 1000 : false),
  })

export function useStartClaim() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => post<Claim>('/local/v1/claim'),
    onSuccess: (c) => qc.setQueryData(keys.claim, c),
    onError: (e) => {
      // Already set up: show the status that says so.
      if (e instanceof LocalApiError && e.code === 'already_set_up') void qc.invalidateQueries({ queryKey: keys.status })
    },
  })
}

export function useCancelClaim() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => post<Claim>('/local/v1/claim/cancel'),
    onSuccess: (c) => qc.setQueryData(keys.claim, c),
  })
}
