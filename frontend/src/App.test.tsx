import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { App } from './App'

afterEach(() => {
  cleanup()
  window.history.replaceState(null, '', '/')
})

describe('Sentra routes', () => {
  it('renders the landing page with working section targets and scanner links', () => {
    render(<App />)
    expect(screen.getByRole('heading', { level: 1, name: 'Trust every line.' })).toBeDefined()

    const navigation = screen.getByRole('navigation', { name: 'Main navigation' })
    for (const link of within(navigation).getAllByRole('link')) {
      const target = link.getAttribute('href')
      expect(target).toMatch(/^#/)
      expect(document.getElementById(target?.slice(1) ?? '')).not.toBeNull()
    }
    expect(screen.getAllByRole('link', { name: 'Open scanner' }).map((link) => link.getAttribute('href')))
      .toEqual(['/scan', '/scan', '/scan'])
  })

  it('reserves a separate dashboard route with a link back to the overview', () => {
    window.history.replaceState(null, '', '/scan')
    render(<App />)
    expect(screen.getByRole('heading', { level: 1, name: 'Scanner dashboard' })).toBeDefined()
    expect(screen.getByRole('link', { name: 'Return to overview' }).getAttribute('href')).toBe('/')
  })
})
