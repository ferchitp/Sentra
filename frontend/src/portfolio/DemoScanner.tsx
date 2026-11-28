import { useState } from 'react'
import type { EngineResult, Finding, ScanResult } from '../api/sentra'
import { AnalysisModePicker } from '../features/scanner/AnalysisModePicker'
import type { AnalysisMode } from '../features/scanner/analysisMode'
import { ScanResults } from '../features/scanner/ScanResults'
import { PortfolioHeader } from './PortfolioHeader'

const examples = {
  placeholder: { title: 'Hardcoded placeholder', source: '# Synthetic example; this is not a credential.\npassword = "demo-placeholder"' },
  environment: { title: 'Deployment configuration', source: 'from os import getenv\n\nlabel = getenv("DISPLAY_LABEL", "Sentra")' },
}

const banditExample: Finding = {
  vulnerability_name: 'Hardcoded password placeholder',
  description: 'This illustrates how a static rule can flag a password-like string literal in source.',
  severity: 'LOW', confidence: 'MEDIUM', line_number: 2, cwe_id: 'CWE-259',
  evidence: null, analysis_source: 'bandit',
}

const llmExample: Finding = {
  ...banditExample,
  vulnerability_name: 'Hardcoded credential pattern',
  description: 'This illustrates a broader credential classification for the same source line.',
  severity: 'MEDIUM', confidence: 'HIGH', cwe_id: 'CWE-798',
  evidence: examples.placeholder.source.split('\n')[1], analysis_source: 'llm',
}

function exampleResult(mode: AnalysisMode, hasFinding: boolean): ScanResult {
  const engine = (finding: Finding): EngineResult => ({
    outcome: 'success', latency_seconds: null, findings: hasFinding ? [finding] : [],
  })
  return {
    mode, outcome: 'complete',
    engines: { bandit: mode !== 'llm' ? engine(banditExample) : null, llm: mode !== 'bandit' ? engine(llmExample) : null },
    findings: !hasFinding ? [] : mode === 'hybrid'
      ? [{ origin: 'shared', bandit_index: 0, llm_index: 0, match_reason: 'related_cwe', severity_disagreement: true }]
      : mode === 'bandit' ? [{ origin: 'bandit_only', bandit_index: 0 }] : [{ origin: 'llm_only', llm_index: 0 }],
    metadata: {
      latency_seconds: 0, returned_model: null, prompt_version: null, matching_rule_version: null,
      usage: null, estimated_cost_nanodollars: null, reported_cost_nanodollars: null,
    },
  }
}

export function DemoScanner() {
  const [example, setExample] = useState<keyof typeof examples>('placeholder')
  const [mode, setMode] = useState<AnalysisMode>('bandit')
  const lines = examples[example].source.split('\n')

  return (
    <div className="scanner">
      <a className="skip-link" href="#demo-main">Skip to demo</a>
      <PortfolioHeader />
      <main id="demo-main">
        <section className="scanner-intro">
          <div className="landing-width scanner-intro-layout">
            <div>
              <h1>Scanner demo</h1>
              <p>Explore precomputed results on synthetic Python examples. This page accepts no code and runs no scans.</p>
            </div>
            <span className="connection-status">Offline demonstration</span>
          </div>
        </section>
        <div className="landing-width scanner-workspace">
          <section className="scanner-panel" aria-labelledby="demo-setup">
            <div className="scanner-panel-heading"><h2 id="demo-setup">Example setup</h2></div>
            <div className="scanner-form-body">
              <label className="editor-label" htmlFor="demo-example">Python example</label>
              <select id="demo-example" className="scanner-secondary demo-picker" value={example}
                onChange={event => {
                  const value = event.currentTarget.value
                  if (value === 'placeholder' || value === 'environment') setExample(value)
                }}>
                <option value="placeholder">{examples.placeholder.title}</option>
                <option value="environment">{examples.environment.title}</option>
              </select>
              <div className="code-editor demo-code" aria-label="Read-only Python example" role="region">
                <pre className="editor-gutter" aria-hidden="true">{lines.map((_, i) => i + 1).join('\n')}</pre>
                <pre tabIndex={0}><code>{examples[example].source}</code></pre>
              </div>
              <div className="mode-picker">
                <AnalysisModePicker value={mode} onChange={setMode} />
                <p>Switch modes to see the example reports. These illustrative findings are separate from the research results.</p>
              </div>
            </div>
          </section>
          <ScanResults demo result={exampleResult(mode, example === 'placeholder')} loading={false} error={null} />
        </div>
      </main>
    </div>
  )
}
