import { describe, expect, it } from 'vitest'
import { safeLink } from './links.ts'

describe('safeLink', () => {
  it('keeps web links', () => {
    expect(safeLink('https://dashboard.example.gg/tunnels/new')).toBe('https://dashboard.example.gg/tunnels/new')
    expect(safeLink('http://localhost:5173/claim')).toBe('http://localhost:5173/claim')
    expect(safeLink('http://127.0.0.1:8080/')).toBe('http://127.0.0.1:8080/')
  })

  it('drops everything else', () => {
    for (const url of [
      null,
      '',
      'not a url',
      'javascript:alert(1)',
      'JavaScript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'file:///etc/passwd',
      'http://evil.example/',
      'http://localhost.evil.example/',
      'http://127.0.0.1:80@evil.example/',
      'https://dashboard.example.gg@evil.example/',
      'https://user:pass@evil.example/',
      '//evil.example/',
    ]) {
      expect(safeLink(url), String(url)).toBeNull()
    }
  })
})
