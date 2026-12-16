import { useEffect, useRef, useState, type ReactNode, type SubmitEvent } from 'react'
import { Link } from 'react-router'
import { LocalApiError } from '../api/client.ts'
import { useSetPort, useSetProxy } from '../api/queries.ts'
import type { Extra, Port, ProxyVersion, Server, Status } from '../api/types.ts'
import { portOf } from '../fix.ts'
import { extraName, headline, portError, proxyError } from '../words.ts'
import { Button, Copy, Item, Notice } from './bits.tsx'

// Shared by the list of games and a game's own page.

/** What is wrong with this computer's connection, for screens about games. */
export function NotOnline({ status }: { status: Status }) {
  if (status.state === 'online') return null
  const h = headline(status)
  return (
    <Notice
      tone={h.status === 'offline' ? 'bad' : h.status === 'checking' ? 'plain' : 'warn'}
      icon={h.status === 'checking' ? undefined : 'alert'}
      title={h.title}
      action={
        h.status === 'offline' ? (
          <Link className="btn btn--plain" to="/connection">
            See why
          </Link>
        ) : undefined
      }
    >
      {h.body}
    </Notice>
  )
}

/** The game's extra ports, and where each one leads on this computer. */
export function ExtraPorts({ server, configFile }: { server: Server; configFile: string }) {
  const [open, setOpen] = useState<string | null>(null)
  return server.extras.map((e) => (
    <LocalPort key={e.profile} server={server} extra={e} configFile={configFile} open={open === e.profile} setOpen={(on) => setOpen(on ? e.profile : null)} />
  ))
}

/** The port of the host's server, or of an extra port. Changing it puts a box where the value was: the row keeps its size. */
export function LocalPort({ server, extra, configFile, open, setOpen }: { server: Server; extra?: Extra; configFile: string; open: boolean; setOpen: (open: boolean) => void }) {
  const button = useRef<HTMLButtonElement>(null)
  const was = useRef(false)
  const [saved, setSaved] = useState(false)
  // Closing the form puts focus back on the button that opens it.
  useEffect(() => {
    if (was.current && !open) button.current?.focus()
    was.current = open
  }, [open])
  if (open) {
    return (
      <PortForm
        server={server}
        extra={extra}
        configFile={configFile}
        close={(done) => {
          setSaved(done)
          setOpen(false)
        }}
      />
    )
  }
  const target = (extra ?? server).local_target
  const words = target ? 'Change port' : 'Set port'
  const name = extra && extraName(extra)
  return (
    <Item
      label={name ?? 'Runs on'}
      action={
        <button ref={button} type="button" className="btn btn--plain" aria-label={name && `${words} of ${name}`} onClick={() => setOpen(true)}>
          {words}
        </button>
      }
    >
      {target ?? 'Not set'}
      <span className="sr" role="status">
        {saved ? 'Port saved.' : ''}
      </span>
    </Item>
  )
}

function PortForm({ server, extra, configFile, close }: { server: Server; extra?: Extra; configFile: string; close: (saved: boolean) => void }) {
  const needs = extra ? null : server.needs_port
  const name = extra && extraName(extra)
  const id = extra ? `port-${extra.profile}` : 'port'
  const [text, setText] = useState(portOf((extra ?? server).local_target) || (needs ? String(needs) : ''))
  const [invalid, setInvalid] = useState(false)
  const save = useSetPort()
  const count = extra ? 1 : server.port_span
  const highest = 65536 - count
  const typed = /^\d{1,5}$/.test(text.trim()) ? Number(text) : 0
  const port = typed <= highest ? typed : 0
  const failed = !invalid && save.isError ? (save.error instanceof LocalApiError ? save.error.code : 'unexpected') : null
  const submit = (e: SubmitEvent) => {
    e.preventDefault()
    setInvalid(!port)
    if (port) save.mutate({ id: server.id, port, ...(extra && { extra: extra.profile }) }, { onSuccess: () => close(true) })
  }
  // One short note, beside the box: the row must not grow when it opens.
  const note = needs
    ? `Must be ${needs}, in the game’s settings too.`
    : count > 1
      ? port
        ? `Uses ${port} to ${port + count - 1}`
        : ''
      : server.players_online && !extra
        ? 'Players may have to rejoin.'
        : ''
  return (
    <form className="item" onSubmit={submit} noValidate>
      <label className="item__name" htmlFor={id}>
        {name ?? 'Runs on'}
      </label>
      <div className="item__value item__value--edit">
        <input
          id={id}
          aria-label={name ? `Port of ${name}` : count > 1 ? 'First port your server uses' : 'Port your server uses'}
          className="input"
          inputMode="numeric"
          autoComplete="off"
          maxLength={5}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Escape') close(false)
          }}
          aria-describedby={failed ? `${id}-error` : invalid || note ? `${id}-note` : undefined}
          aria-invalid={invalid || failed !== null}
          autoFocus
          onFocus={(e) => e.target.select()}
        />
        {invalid ? (
          <span id={`${id}-note`} role="alert" className="item__hint is-bad">
            Type a port from 1 to {highest}.
          </span>
        ) : note ? (
          <span id={`${id}-note`} className="item__hint">
            {note}
          </span>
        ) : null}
      </div>
      <div className="item__end">
        <Button look="quiet" onClick={() => close(false)}>
          Cancel
        </Button>
        <button type="submit" className="btn btn--accent" disabled={save.isPending}>
          {save.isPending ? 'Saving…' : 'Save'}
        </button>
      </div>
      {failed ? (
        <div className="item__more">
          <p id={`${id}-error`} role="alert" className="is-bad">
            {portError(failed)}
          </p>
          {failed === 'save_failed' ? <LocalPortHelp server={server} extra={extra} configFile={configFile} summary="Show how" /> : null}
        </div>
      ) : null}
    </form>
  )
}

/** How to change the port by hand, where the host app may not change its own settings file. */
function LocalPortHelp({ server, extra, configFile, summary }: { server: Server; extra?: Extra; configFile: string; summary: string }) {
  return (
    <ByHand server={server} configFile={configFile} summary={summary} line={extra ? `extra_ports = { ${extra.profile} = PORT }` : 'local = "127.0.0.1:PORT"'}>
      Put this in the settings file, with your {extra ? 'mod' : 'server'}’s port in place of PORT. If this game is already in there, change its “{extra ? 'extra_ports' : 'local'}” line.
    </ByHand>
  )
}

/** PROXY protocol for each way players connect (TCP, UDP). It saves as soon as one is chosen. */
export function ProxyProtocol({ server, configFile }: { server: Server; configFile: string }) {
  const ports = server.ports.filter((p, i, all) => all.findIndex((o) => o.protocol === p.protocol) === i)
  return ports.map((p) => <ProxyChoice key={p.protocol} server={server} port={p} alone={ports.length === 1} configFile={configFile} />)
}

const VERSIONS: Record<ProxyVersion, string> = { off: 'Off', v1: 'Version 1', v2: 'Version 2' }

function ProxyChoice({ server, port, alone, configFile }: { server: Server; port: Port; alone: boolean; configFile: string }) {
  const save = useSetProxy()
  const id = `proxy-${port.protocol}`
  const code = save.isError ? (save.error instanceof LocalApiError ? save.error.code : 'unexpected') : null
  // Version 1 has no form for UDP.
  const versions: ProxyVersion[] = port.protocol === 'udp' ? ['off', 'v2'] : ['off', 'v1', 'v2']
  return (
    <div className="item">
      <label className="item__name" htmlFor={id}>
        {alone ? 'PROXY protocol' : `PROXY protocol for ${port.protocol.toUpperCase()}`}
      </label>
      <div className="item__value">
        <select
          id={id}
          className="input input--select"
          value={save.isPending ? save.variables.version : port.proxy_protocol}
          onChange={(e) => {
            const version = versions.find((v) => v === e.target.value)
            if (version) save.mutate({ id: server.id, protocol: port.protocol, version })
          }}
          aria-describedby={`${id}-hint`}
        >
          {versions.map((v) => (
            <option key={v} value={v}>
              {VERSIONS[v]}
            </option>
          ))}
        </select>
        <span className="sr" role="status">
          {save.isSuccess ? 'PROXY protocol saved.' : ''}
        </span>
      </div>
      <span className="item__hint" id={`${id}-hint`}>
        Must match your server
      </span>
      {code ? (
        <div className="item__more">
          <p role="alert" className="is-bad">
            {proxyError(code)}
          </p>
          {code === 'save_failed' && save.variables ? (
            <ByHand
              server={server}
              configFile={configFile}
              summary="Show how"
              line={`${port.protocol === 'udp' ? 'proxy_protocol_udp' : 'proxy_protocol'} = "${save.variables.version}"`}
            >
              Put this in the settings file. If this game is already in there, add only the last line to it.
            </ByHand>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

/** A change to the settings file, for the host to make. */
function ByHand({ server, configFile, summary, line, children }: { server: Server; configFile: string; summary: string; line: string; children: ReactNode }) {
  return (
    <details className="more">
      <summary>{summary}</summary>
      <p>{children}</p>
      <pre>{`[[tunnel]]\nid = "${server.id}"\n${line}`}</pre>
      <p>Then restart the host app. The file is here:</p>
      <Copy className="path" value={configFile} label="Copy file path" />
    </details>
  )
}
