import type { ReactElement, SVGProps } from 'react'

/*
 * The icon set: drawn for this system on a 24 × 24 grid with a 2 px round
 * stroke, 2 px corner radius on boxes, and a 2 px safe margin. Add an icon by
 * adding an entry here; keep to the same grid and stroke.
 */
const ICONS = {
  copy: (
    <>
      <rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2.5" />
      <path d="M15.5 8.5V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7.5a2 2 0 0 0 2 2h2.5" />
    </>
  ),
  check: <path d="M5 12.5l4.5 4.5L19 7.5" />,
  'arrow-left': <path d="M19 12H5M11 6l-6 6 6 6" />,
  'arrow-right': <path d="M5 12h14M13 6l6 6-6 6" />,
  'chevron-down': <path d="M6 9.5l6 6 6-6" />,
  'chevron-right': <path d="M9.5 6l6 6-6 6" />,
  external: <path d="M14 4h6v6M20 4l-8.5 8.5M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4" />,
  link: (
    <path d="M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1" />
  ),
  server: (
    <>
      <rect x="4" y="4" width="16" height="7" rx="2" />
      <rect x="4" y="13" width="16" height="7" rx="2" />
      <path d="M8 7.5h.01M8 16.5h.01" />
    </>
  ),
  gamepad: (
    <>
      <path d="M7.5 7h9a5 5 0 0 1 4.9 4l.9 4.6a2.3 2.3 0 0 1-4 1.9L16 15H8l-2.3 2.5a2.3 2.3 0 0 1-4-1.9L2.6 11a5 5 0 0 1 4.9-4z" />
      <path d="M8 9.5v3M6.5 11h3M14.5 11h.01M17 11h.01" />
    </>
  ),
  computer: (
    <>
      <rect x="3" y="4" width="18" height="12" rx="2" />
      <path d="M8.5 20h7M12 16v4" />
    </>
  ),
  user: (
    <>
      <circle cx="12" cy="8" r="4" />
      <path d="M4.5 20c1.4-3.4 4.2-5 7.5-5s6.1 1.6 7.5 5" />
    </>
  ),
  signal: (
    <>
      <circle cx="12" cy="12" r="2" />
      <path d="M8.6 15.4a4.8 4.8 0 0 1 0-6.8M15.4 8.6a4.8 4.8 0 0 1 0 6.8M5.7 18.3a8.9 8.9 0 0 1 0-12.6M18.3 5.7a8.9 8.9 0 0 1 0 12.6" />
    </>
  ),
  'signal-off': (
    <>
      <circle cx="12" cy="12" r="2" />
      <path d="M8.6 15.4a4.8 4.8 0 0 1-.6-6M5.7 18.3a8.9 8.9 0 0 1-1.4-10.6M18.3 5.7a8.9 8.9 0 0 1 2 9.5M4 4l16 16" />
    </>
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c2.4 2.6 3.6 5.6 3.6 9s-1.2 6.4-3.6 9c-2.4-2.6-3.6-5.6-3.6-9S9.6 5.6 12 3z" />
    </>
  ),
  alert: (
    <>
      <path d="M10.3 4.6a2 2 0 0 1 3.4 0l7.4 12.9a2 2 0 0 1-1.7 3H4.6a2 2 0 0 1-1.7-3z" />
      <path d="M12 10v3.5M12 17h.01" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5.5M12 7.5h.01" />
    </>
  ),
  'check-circle': (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M8 12.5l2.8 2.8L16 9.8" />
    </>
  ),
  'x-circle': (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M9 9l6 6M15 9l-6 6" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="10.5" width="14" height="10" rx="2" />
      <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5M12 14.5v2" />
    </>
  ),
  plug: <path d="M12 21v-4.5M9 7.5V3M15 7.5V3M6.5 7.5h11V11a5.5 5.5 0 0 1-11 0z" />,
  wrench: <path d="M14.6 6.4a1.2 1.2 0 0 0 0 1.6L16 9.4a1.2 1.2 0 0 0 1.6 0l3-3a5.5 5.5 0 0 1-7.3 7.2l-6.4 6.4a2 2 0 0 1-2.9-2.9l6.4-6.4a5.5 5.5 0 0 1 7.2-7.3z" />,
  power: <path d="M12 3.5v8M7.1 6.6a7 7 0 1 0 9.8 0" />,
  sliders: (
    <>
      <path d="M4 7h8.5M17.5 7H20M4 17h2.5M11.5 17H20" />
      <circle cx="15" cy="7" r="2.5" />
      <circle cx="9" cy="17" r="2.5" />
    </>
  ),
  refresh: <path d="M19.5 10.5A7.8 7.8 0 0 0 5.6 7.4L4.5 9M4.5 4.5V9H9M4.5 13.5a7.8 7.8 0 0 0 13.9 3.1l1.1-1.6M19.5 19.5V15H15" />,
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7.5V12l3 2" />
    </>
  ),
  search: (
    <>
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="M15.5 15.5L20 20" />
    </>
  ),
  shield: <path d="M12 3l7 2.8V11c0 4.6-3 8.2-7 10-4-1.8-7-5.4-7-10V5.8z" />,
  zap: <path d="M13 3L5 13.5h6.2L10.5 21l8-10.5h-6.2z" />,
  home: <path d="M4 10.5L12 4l8 6.5V19a1 1 0 0 1-1 1h-4.5v-5.5h-5V20H5a1 1 0 0 1-1-1z" />,
  download: <path d="M12 4v11M7 10.5l5 5 5-5M5 20h14" />,
  route: (
    <>
      <circle cx="6" cy="18" r="2.5" />
      <circle cx="18" cy="6" r="2.5" />
      <path d="M8.5 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.5" />
    </>
  ),
  flag: <path d="M5 21V4.5M5 4.5h11.5l-2.2 4 2.2 4H5" />,
} satisfies Record<string, ReactElement>

export type IconName = keyof typeof ICONS

export interface IconProps extends Omit<SVGProps<SVGSVGElement>, 'name'> {
  name: IconName
  /** Rendered size in px (default 20). Use 16 in dense UI, 24 for emphasis. */
  size?: number
  /**
   * Give a label only when the icon carries meaning on its own (no text
   * beside it). Without one the icon is hidden from assistive technology.
   */
  label?: string
}

export function Icon({ name, size = 20, label, className, strokeWidth = 2, ...rest }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className ? `ui-icon ${className}` : 'ui-icon'}
      focusable="false"
      {...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': true })}
      {...rest}
    >
      {ICONS[name]}
    </svg>
  )
}
