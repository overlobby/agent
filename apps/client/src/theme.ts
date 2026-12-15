import { useCallback, useSyncExternalStore } from 'react'
import type { Theme } from './ui/index.ts'

/*
 * The host app's theme, in localStorage. Not a cookie: on
 * 127.0.0.1 a cookie is shared with every other port, and so with any local
 * program. Same data-theme attribute on <html>.
 */

const KEY = 'overlobby.theme'
const THEMES: readonly Theme[] = ['dark', 'light', 'system']
const listeners = new Set<() => void>()

function read(): Theme {
  try {
    const v = localStorage.getItem(KEY)
    return THEMES.find((t) => t === v) ?? 'dark'
  } catch {
    return 'dark'
  }
}

/** Sets data-theme on <html>. Called once before the first render (main.tsx), so there is no flash. */
export function applyTheme(theme: Theme = read()) {
  document.documentElement.dataset.theme = theme
}

function setTheme(theme: Theme) {
  try {
    localStorage.setItem(KEY, theme)
  } catch {
    // Kept until the window closes, then.
  }
  applyTheme(theme)
  listeners.forEach((l) => l())
}

function subscribe(l: () => void) {
  listeners.add(l)
  return () => listeners.delete(l)
}

/** [theme, setTheme] for the Theme setting. */
export function useTheme(): [Theme, (t: Theme) => void] {
  // What is shown, which is also right when the choice could not be stored.
  const theme = useSyncExternalStore(subscribe, () => THEMES.find((t) => t === document.documentElement.dataset.theme) ?? 'dark')
  return [theme, useCallback((t: Theme) => setTheme(t), [])]
}
