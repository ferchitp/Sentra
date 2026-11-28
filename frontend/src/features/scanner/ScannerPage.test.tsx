import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Finding, ScanResult } from '../../api/sentra'
import { ScannerPage } from './ScannerPage'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const banditFinding: Finding = {
  vulnerability_name: 'hardcoded_password_string',
  description: 'Possible hardcoded password.',
  severity: 'LOW',
  confidence: 'MEDIUM',
  line_number: 2,
  cwe_id: 'CWE-259',
  analysis_source: 'bandit',
  evidence: null,
}

const banditReport = { outcome: 'success', latency_seconds: 0.3, findings: [banditFinding] }
const metadata: ScanResult['metadata'] = {
  latency_seconds: 0.35,
  returned_model: null,
  prompt_version: null,
  matching_rule_version: null,
  usage: null,
  estimated_cost_nanodollars: null,
  reported_cost_nanodollars: null,
}

const banditResult: ScanResult = {
  mode: 'bandit',
  outcome: 'complete',
  engines: { bandit: banditReport, llm: null },
  findings: [{ origin: 'bandit_only', bandit_index: 0 }],
  metadata,
}

const hybridResult: ScanResult = {
  mode: 'hybrid',
  outcome: 'complete',
  engines: {
    bandit: banditReport,
    llm: {
      outcome: 'success',
      latency_seconds: 1.2,
      findings: [{
        ...banditFinding,
        vulnerability_name: 'Hardcoded credential',
        severity: 'HIGH',
        confidence: 'HIGH',
        analysis_source: 'llm',
        cwe_id: 'CWE-798',
        evidence: 'password = "<em>placeholder</em>"',
      }],
    },
  },
  findings: [{
    origin: 'shared',
    bandit_index: 0,
    llm_index: 0,
    match_reason: 'related_cwe',
    severity_disagreement: true,
  }],
  metadata: {
    ...metadata,
    latency_seconds: 1.6,
    returned_model: 'gpt-5.4-mini-2026-03-17',
    prompt_version: '1.0.0',
    matching_rule_version: '1.0.0',
    usage: { input_tokens: 296, output_tokens: 102, cached_input_tokens: 0 },
    estimated_cost_nanodollars: 6_224_250,
    reported_cost_nanodollars: 681_000,
  },
}

function mockBackend(scan: () => Response | Promise<Response>) {
  const post = vi.fn(scan)
  const fetcher = vi.fn(async (url: string, options?: RequestInit) => {
    if (url.endsWith('/health')) return Response.json({ status: 'ok' })
    if (url.endsWith('/api/scan') && options?.method === 'POST') return post()
    throw new Error('Unexpected test request')
  })
  vi.stubGlobal('fetch', fetcher)
  const scanCalls = () => fetcher.mock.calls.filter(([url]) => url.endsWith('/api/scan'))
  return { post, scanCalls }
}

function analyzeButton() {
  return screen.getByRole<HTMLButtonElement>('button', { name: 'Analyze code' })
}

async function startScanner() {
  const user = userEvent.setup()
  render(<ScannerPage />)
  await screen.findByText('Backend connected')
  return user
}

describe('Scanner dashboard', () => {
  it('keeps analysis unavailable until the backend connection recovers', async () => {
    const health = vi.fn()
      .mockRejectedValueOnce(new TypeError('Connection refused'))
      .mockResolvedValueOnce(Response.json({ status: 'ok' }))
    vi.stubGlobal('fetch', health)
    const user = userEvent.setup()
    render(<ScannerPage />)

    await screen.findByText('Backend unavailable')
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    expect(analyzeButton().disabled).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Check again' }))
    await screen.findByText('Backend connected')
    expect(analyzeButton().disabled).toBe(false)
    expect(health.mock.calls.every(([url]) => String(url).endsWith('/health'))).toBe(true)
  })

  it('uses local Bandit by default, loads an example and displays a real-shaped response', async () => {
    const { post, scanCalls } = mockBackend(() => Response.json(banditResult))
    const user = await startScanner()

    expect(screen.getByRole<HTMLInputElement>('radio', { name: 'Bandit' }).checked).toBe(true)
    expect(screen.getByRole('heading', { name: 'No scans yet' })).toBeDefined()
    expect(analyzeButton().disabled).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    const source = screen.getByLabelText<HTMLTextAreaElement>('Python source code').value
    expect(source).toContain('sentra-demo-placeholder')
    expect(screen.getByText(/\/ 16,384 UTF-8 bytes/).textContent).toContain(String(new TextEncoder().encode(source).length))
    await user.click(analyzeButton())

    expect(await screen.findByText('Scan complete')).toBeDefined()
    expect(screen.getByText('Line 2 · CWE-259')).toBeDefined()
    expect(screen.getByText('LOW severity')).toBeDefined()
    expect(screen.getByText('MEDIUM confidence')).toBeDefined()
    expect(screen.getByText('0.350 s')).toBeDefined()
    expect(post).toHaveBeenCalledTimes(1)
    const options = scanCalls()[0][1]!
    expect(JSON.parse(options.body as string)).toEqual({ source, mode: 'bandit' })
    expect(new Headers(options.headers).has('Idempotency-Key')).toBe(false)
    expect(new Headers(options.headers).has('Authorization')).toBe(false)
  })

  it('counts UTF-8 bytes and blocks oversize input without submitting', async () => {
    const { post } = mockBackend(() => Response.json(banditResult))
    await startScanner()
    const source = screen.getByLabelText('Python source code')
    fireEvent.change(source, { target: { value: 'é'.repeat(8_192) } })
    expect(analyzeButton().disabled).toBe(false)
    fireEvent.change(source, { target: { value: 'é'.repeat(8_193) } })
    expect(screen.getByText(/16,386 \/ 16,384 UTF-8 bytes/)).toBeDefined()
    expect(analyzeButton().disabled).toBe(true)
    expect(post).not.toHaveBeenCalled()
  })

  it('resets cloud consent whenever the source or mode changes', async () => {
    const { post } = mockBackend(() => Response.json(hybridResult))
    const user = await startScanner()
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    await user.click(screen.getByRole('radio', { name: 'LLM' }))
    expect(analyzeButton().disabled).toBe(true)
    await user.click(screen.getByRole('checkbox', { name: /consent to sending/ }))
    expect(analyzeButton().disabled).toBe(false)
    fireEvent.change(screen.getByLabelText('Python source code'), { target: { value: 'x = 1' } })
    expect(screen.getByRole<HTMLInputElement>('checkbox', { name: /consent to sending/ }).checked).toBe(false)
    await user.click(screen.getByRole('checkbox', { name: /consent to sending/ }))
    await user.click(screen.getByRole('radio', { name: 'Hybrid' }))
    expect(analyzeButton().disabled).toBe(true)
    expect(post).not.toHaveBeenCalled()
  })

  it('retries cloud work only on request with the same key and shows the shared reports', async () => {
    let responseCount = 0
    const { post, scanCalls } = mockBackend(() => ++responseCount === 1
      ? Response.json({ error: 'scan_in_progress' }, { status: 409 })
      : Response.json(hybridResult))
    const user = await startScanner()
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    await user.click(screen.getByRole('radio', { name: 'Hybrid' }))
    await user.click(screen.getByRole('checkbox', { name: /consent to sending/ }))
    await user.click(analyzeButton())

    expect((await screen.findByRole('alert')).textContent).toContain('still running')
    expect(post).toHaveBeenCalledTimes(1)
    await user.click(analyzeButton())

    const card = (await screen.findByRole('heading', { name: 'Shared finding' })).closest('article')!
    expect(within(card).getByText('Related CWE match')).toBeDefined()
    expect(within(card).getByText('Severity differs')).toBeDefined()
    expect(within(card).getByText('Line 2 · CWE-259')).toBeDefined()
    expect(within(card).getByText('Line 2 · CWE-798')).toBeDefined()
    expect(within(card).getByText('password = "<em>placeholder</em>"')).toBeDefined()
    expect(card.querySelector('em')).toBeNull()
    expect(screen.getByText('296 input · 102 output')).toBeDefined()
    expect(screen.getByText('$0.000681')).toBeDefined()
    const keys = scanCalls().map(([, options]) => new Headers(options?.headers).get('Idempotency-Key'))
    expect(keys[0]).toBeTruthy()
    expect(keys[1]).toBe(keys[0])
    expect(post).toHaveBeenCalledTimes(2)
    expect(analyzeButton().disabled).toBe(true)
  })

  it('shows loading, disables the editor and prevents additional submission', async () => {
    let finish!: (response: Response) => void
    const { post } = mockBackend(() => new Promise((resolve) => { finish = resolve }))
    const user = await startScanner()
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    await user.click(analyzeButton())
    expect(await screen.findByRole('heading', { name: 'Analyzing Python source' })).toBeDefined()
    expect(screen.getByLabelText<HTMLTextAreaElement>('Python source code').disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Analyzing…' }).disabled).toBe(true)
    expect(post).toHaveBeenCalledTimes(1)
    finish(Response.json(banditResult))
    expect(await screen.findByText('Scan complete')).toBeDefined()
  })

  it('distinguishes a completed empty scan from failed engine work', async () => {
    let count = 0
    mockBackend(() => Response.json({
      ...banditResult,
      outcome: ++count === 1 ? 'complete' : 'failed',
      engines: {
        bandit: count === 1 ? { ...banditReport, findings: [] }
          : { outcome: 'timeout', latency_seconds: 1, findings: null },
        llm: null,
      },
      findings: [],
    }))
    const user = await startScanner()
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    await user.click(analyzeButton())
    expect(await screen.findByText('No findings were reported in this scan.')).toBeDefined()
    await user.click(analyzeButton())
    expect(await screen.findByText('Scan failed')).toBeDefined()
    expect(screen.getByText('Timed out')).toBeDefined()
    expect(screen.queryByText('No findings were reported in this scan.')).toBeNull()
  })

  it('keeps completed Bandit findings visible when the cloud reviewer fails', async () => {
    mockBackend(() => Response.json({
      ...hybridResult,
      outcome: 'partial',
      engines: { bandit: banditReport, llm: { outcome: 'budget_exhausted', latency_seconds: 0.01, findings: null } },
      findings: [{ origin: 'bandit_only', bandit_index: 0 }],
    }))
    const user = await startScanner()
    await user.click(screen.getByRole('button', { name: 'Load example' }))
    await user.click(screen.getByRole('radio', { name: 'Hybrid' }))
    await user.click(screen.getByRole('checkbox', { name: /consent to sending/ }))
    await user.click(analyzeButton())

    expect(await screen.findByText('Partial scan')).toBeDefined()
    expect(screen.getByText('Local spending limit reached')).toBeDefined()
    expect(screen.getByText('Line 2 · CWE-259')).toBeDefined()
  })
})
