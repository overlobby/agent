/**
 * The only way a URL from the host app's answers becomes a link: web links
 * only, so a bad answer can never become a script link. Plain http only to
 * this computer, and never with a user name in it (`https://a@b` goes to b).
 */
export function safeLink(url: string | null): string | null {
  if (!url) return null
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return null
  }
  if (u.username || u.password) return null
  if (u.protocol === 'https:') return u.href
  if (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) return u.href
  return null
}

/**
 * Opens a `safeLink` in a new tab without a click on it, and says whether it
 * is known to have opened. A pop-up blocker answers null; so does the desktop
 * window, which hands the link to the browser itself.
 */
export function openLink(link: string): boolean {
  // Not `noopener`: with it the answer is always null.
  const tab = window.open(link, '_blank')
  if (!tab) return false
  tab.opener = null
  return true
}
