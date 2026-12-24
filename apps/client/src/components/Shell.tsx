import { useEffect, useRef, type ReactNode } from 'react'
import { Link, useLocation } from 'react-router'
import { Icon, type IconName } from '../ui/index.ts'
import type { Status } from '../api/types.ts'
import { headline } from '../words.ts'

interface Item {
  to: string
  label: string
  icon: IconName
}
const OVERVIEW: Item = { to: '/', label: 'Overview', icon: 'home' }
const HOSTING: Item[] = [
  { to: '/games', label: 'Games', icon: 'gamepad' },
  { to: '/connection', label: 'Connection', icon: 'signal' },
]
const PLAYING: Item[] = [{ to: '/boost', label: 'Boost', icon: 'zap' }]

/** The window: a sidebar that blends into the title bar, and one pane that scrolls on its own. `under`: a message covers it all, so nothing here can be reached. */
export function Shell({ status, under, children }: { status: Status; under: boolean; children: ReactNode }) {
  const { pathname, state } = useLocation()
  const first = useRef(true)
  // After a screen change, focus goes to its heading (not on first load).
  useEffect(() => {
    if (first.current) first.current = false
    else document.querySelector<HTMLElement>('main h1')?.focus()
  }, [pathname])
  const h = headline(status)
  // A game's page belongs to Games.
  const section = pathname.startsWith('/games/') ? '/games' : pathname
  const link = (n: Item) => (
    <Link
      key={n.to}
      to={n.to}
      className={n.to === section ? 'nav active' : 'nav'}
      aria-current={n.to === pathname ? 'page' : n.to === section ? 'true' : undefined}
      title={n.label}
      draggable={false}
    >
      <Icon name={n.icon} size={18} />
      <span>{n.label}</span>
    </Link>
  )
  return (
    <div className="shell" inert={under}>
      <header className="sidebar">
        <nav aria-label="Main">
          {link(OVERVIEW)}
          {/* Without boost there is nothing for players here, so nothing to tell apart. */}
          {status.boost ? (
            <>
              <NavGroup title="Hosting">{HOSTING.map(link)}</NavGroup>
              <NavGroup title="Playing">{PLAYING.map(link)}</NavGroup>
            </>
          ) : (
            HOSTING.map(link)
          )}
          <div className="nav--last">
            {status.update.ready && section !== '/settings' ? (
              <Link to="/settings" className="nav" title="Update ready" draggable={false}>
                <Icon name="download" size={18} />
                <span>Update ready</span>
              </Link>
            ) : null}
            <Link
              to="/settings"
              state={pathname === '/settings' ? state : { from: pathname }}
              className={pathname === '/settings' ? 'me active' : 'me'}
              aria-current={pathname === '/settings' ? 'page' : undefined}
              title="Settings"
              draggable={false}
            >
              <span className="me__icon">
                <Icon name="computer" size={18} />
                <i className={`dot is-${h.status}`} />
              </span>
              <span className="me__text">
                <strong>{status.this_pc.name || 'This computer'}</strong>
                <span role="status">{h.short}</span>
              </span>
              <span className="ui-visually-hidden">Settings</span>
              <Icon name="sliders" size={18} className="me__open" />
            </Link>
          </div>
        </nav>
      </header>
      <main key={pathname}>{children}</main>
    </div>
  )
}

function NavGroup({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="navgroup" role="group" aria-label={title}>
      <p aria-hidden="true">{title}</p>
      {children}
    </div>
  )
}

/** A screen: its fixed header with the one h1, and the content that scrolls under it. `back`: it was opened from Games. */
export function Screen({ title, back, aside, children }: { title: string; back?: boolean; aside?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title} · Overlobby`
  }, [title])
  return (
    <>
      <header className="head">
        {back ? (
          <Link className="head__back" to="/games" aria-label="Back to Games" title="Back to Games" draggable={false}>
            <Icon name="arrow-left" size={18} />
          </Link>
        ) : null}
        <h1 tabIndex={-1}>{title}</h1>
        {aside}
      </header>
      <div className="scroll">
        <div className="body">{children}</div>
      </div>
    </>
  )
}

/** A titled list of rows; `plain` leaves out the box around them. */
export function Group({ title, aside, plain, children }: { title: string; aside?: ReactNode; plain?: boolean; children: ReactNode }) {
  const id = `group-${title.toLowerCase().replace(/\W+/g, '-')}`
  return (
    <section className="group" aria-labelledby={id}>
      <div className="group__head">
        <h2 id={id}>{title}</h2>
        {aside}
      </div>
      <div className={plain ? undefined : 'box'}>{children}</div>
    </section>
  )
}
