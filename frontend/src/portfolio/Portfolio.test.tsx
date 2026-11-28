import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'
import { LandingPage } from '../LandingPage'
import { DemoScanner } from './DemoScanner'
import { ResearchPage } from './ResearchPage'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

it('switches precomputed reports without network calls or editable source', async () => {
  const fetch = vi.fn()
  vi.stubGlobal('fetch', fetch)
  const user = userEvent.setup()
  render(<DemoScanner />)
  expect(screen.getByText('Offline demonstration')).toBeTruthy()
  expect(screen.queryByRole('textbox')).toBeNull()
  expect(screen.queryByRole('button', { name: /analyze/i })).toBeNull()
  expect(screen.getByRole('heading', { name: 'Bandit only' })).toBeTruthy()

  await user.click(screen.getByRole('radio', { name: 'LLM' }))
  expect(screen.getByRole('heading', { name: 'LLM only' })).toBeTruthy()
  await user.click(screen.getByRole('radio', { name: 'Hybrid' }))
  const finding = screen.getByRole('article')
  expect(within(finding).getByText('Related CWE match')).toBeTruthy()
  expect(within(finding).getByText('Severity differs')).toBeTruthy()
  expect(screen.queryByText('Total latency')).toBeNull()

  await user.selectOptions(screen.getByRole('combobox', { name: 'Python example' }), 'environment')
  expect(screen.getByText('This example has no findings for the selected mode.')).toBeTruthy()
  expect(fetch).not.toHaveBeenCalled()
})

it('routes public scanner buttons to the demo and links the research overview', () => {
  render(<LandingPage portfolio />)
  for (const link of screen.getAllByRole('link', { name: 'Open scanner' })) {
    expect(link.getAttribute('href')).toBe('/scan/')
  }
  expect(screen.getByRole('link', { name: 'Explore the research' }).getAttribute('href')).toBe('/research/')
})

it('presents the approved research PDF and an accessible chart data table', () => {
  render(<ResearchPage />)
  expect(screen.getAllByRole('link', { name: 'Read the research report (PDF)' })[0].getAttribute('href'))
    .toBe('/research/sentra-research-report.pdf')
  expect(screen.getByRole('table', { name: 'OWASP finding-level metrics' })).toBeTruthy()
  expect(screen.getByText(/all missed both labeled CWE-208/)).toBeTruthy()
})
