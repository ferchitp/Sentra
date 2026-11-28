import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import {
  checkBackend,
  MAX_SOURCE_BYTES,
  PAID_RETRY_WINDOW_MS,
  scanSource,
} from '../../api/sentra'
import type { ScanResult } from '../../api/sentra'
import { Brand } from '../../LandingPage'
import { AnalysisModePicker } from './AnalysisModePicker'
import type { AnalysisMode } from './analysisMode'
import { ScanResults } from './ScanResults'
import { SourceEditor } from './SourceEditor'
import './scanner.css'

const example = '# Synthetic example. This value is a placeholder.\npassword = "sentra-demo-placeholder"\n'

const connectionLabels = {
  checking: 'Checking backend',
  online: 'Backend connected',
  offline: 'Backend unavailable',
} as const

const modeDescriptions = {
  bandit: 'Bandit reviews Python on this machine.',
  llm: 'The LLM reviewer analyzes source using OpenAI.',
  hybrid: 'Compare local Bandit findings with the OpenAI reviewer.',
} satisfies Record<AnalysisMode, string>

export function ScannerPage() {
  const [source, setSource] = useState('')
  const [mode, setMode] = useState<AnalysisMode>('bandit')
  const [consent, setConsent] = useState(false)
  const [connection, setConnection] = useState<keyof typeof connectionLabels>('checking')
  const [connectionCheck, setConnectionCheck] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ScanResult | null>(null)
  const [expired, setExpired] = useState(false)
  const activeScan = useRef(false)
  const paidAttempt = useRef<{ key: string; started: number } | null>(null)
  const cloudMode = mode !== 'bandit'
  const byteCount = new TextEncoder().encode(source).length
  const canAnalyze = connection === 'online' && !loading && !!source.trim() &&
    byteCount <= MAX_SOURCE_BYTES && (!cloudMode || (consent && !result && !expired))

  useEffect(() => {
    const controller = new AbortController()
    const timeout = window.setTimeout(() => {
      controller.abort()
      setConnection('offline')
    }, 4_000)

    checkBackend(controller.signal).then((online) => {
      if (!controller.signal.aborted) setConnection(online ? 'online' : 'offline')
    }).catch(() => {
      if (!controller.signal.aborted) setConnection('offline')
    }).finally(() => window.clearTimeout(timeout))

    return () => {
      controller.abort()
      window.clearTimeout(timeout)
    }
  }, [connectionCheck])

  function clearSubmission() {
    setConsent(false)
    setResult(null)
    setError(null)
    setExpired(false)
    paidAttempt.current = null
  }

  function changeSource(nextSource: string) {
    if (nextSource === source) return
    setSource(nextSource)
    clearSubmission()
  }

  function changeMode(nextMode: AnalysisMode) {
    if (nextMode === mode) return
    setMode(nextMode)
    clearSubmission()
  }

  async function analyze(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canAnalyze || activeScan.current) return
    if (cloudMode && paidAttempt.current &&
        performance.now() - paidAttempt.current.started >= PAID_RETRY_WINDOW_MS) {
      setExpired(true)
      setError('The cloud retry window expired. Change the source or mode before starting a new scan.')
      return
    }

    activeScan.current = true
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      if (cloudMode && !paidAttempt.current) {
        paidAttempt.current = { key: crypto.randomUUID(), started: performance.now() }
      }
      setResult(await scanSource(source, mode, cloudMode ? paidAttempt.current?.key : undefined))
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The scan could not be completed.')
    } finally {
      activeScan.current = false
      setLoading(false)
    }
  }

  return (
    <div className="scanner">
      <a className="skip-link" href="#scanner-main">Skip to scanner</a>
      <header className="landing-header">
        <div className="landing-width scanner-header">
          <Brand />
          <nav aria-label="Scanner navigation">
            <a className="landing-button header-button" href="/">Back to overview</a>
          </nav>
        </div>
      </header>

      <main id="scanner-main">
        <section className="scanner-intro">
          <div className="landing-width scanner-intro-layout">
            <div>
              <h1>Security scanner</h1>
              <p>Inspect Python source and review the evidence behind each finding.</p>
            </div>
            <div className="connection">
              <span className={`connection-status connection-${connection}`} role="status">
                <span aria-hidden="true" />{connectionLabels[connection]}
              </span>
              <button className="connection-button" type="button" disabled={connection === 'checking'}
                onClick={() => {
                  setConnection('checking')
                  setConnectionCheck((previous) => previous + 1)
                }}>
                Check again
              </button>
            </div>
          </div>
        </section>

        <div className="landing-width scanner-workspace">
          <form className="scanner-panel scanner-form" aria-labelledby="input-title" onSubmit={analyze}>
            <div className="scanner-panel-heading">
              <h2 id="input-title">Scan setup</h2>
              <button className="scanner-secondary" type="button" disabled={loading}
                onClick={() => changeSource(example)}>Load example</button>
            </div>
            <div className="scanner-form-body">
              <SourceEditor source={source} byteCount={byteCount} disabled={loading} onChange={changeSource} />
              <div className="mode-picker">
                <AnalysisModePicker value={mode} onChange={changeMode} disabled={loading} />
                <p>{modeDescriptions[mode]}</p>
              </div>
              {cloudMode && (
                <div className="cloud-consent">
                  <h3>Cloud analysis</h3>
                  <label>
                    <input type="checkbox" checked={consent} disabled={loading}
                      onChange={(event) => setConsent(event.currentTarget.checked)} />
                    <span>I consent to sending this Python source to OpenAI for analysis. This may incur API charges.</span>
                  </label>
                </div>
              )}
              {connection === 'offline' && <p className="scanner-help">Start the local FastAPI backend, then check the connection again.</p>}
              {cloudMode && result && <p className="scanner-help">Change the source or mode to start another scan.</p>}
              <button className="scanner-submit" type="submit" disabled={!canAnalyze}>
                {loading ? 'Analyzing…' : 'Analyze code'}
              </button>
            </div>
          </form>
          <ScanResults result={result} loading={loading} error={error} />
        </div>
      </main>
    </div>
  )
}
