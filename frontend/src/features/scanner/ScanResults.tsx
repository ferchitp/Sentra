import type { Finding, ScanResult } from '../../api/sentra'

const outcomeLabels = {
  complete: 'Scan complete',
  partial: 'Partial scan',
  failed: 'Scan failed',
} as const

const engineNames = { bandit: 'Bandit', llm: 'LLM reviewer' } as const
const engineOutcomes: Readonly<Record<string, string>> = {
  success: 'Completed',
  timeout: 'Timed out',
  invalid_source: 'Invalid Python source',
  source_too_large: 'Source exceeds the size limit',
  scanner_error: 'Scanner error',
  execution_error: 'Engine error',
  budget_exhausted: 'Local spending limit reached',
  budget_error: 'Spending ledger unavailable',
  api_error: 'Cloud request failed',
  refused: 'Cloud reviewer declined the request',
  incomplete: 'Cloud response incomplete',
  invalid_response: 'Invalid cloud response',
  validation_failed: 'Cloud findings did not pass validation',
}

function seconds(value: number) {
  return `${value.toFixed(3)} s`
}

const dollars = new Intl.NumberFormat('en-US', {
  style: 'currency', currency: 'USD', maximumFractionDigits: 9,
})

function FindingDetails({ finding }: { finding: Finding }) {
  return (
    <div className="engine-finding">
      <p className="engine-name">{engineNames[finding.analysis_source]}</p>
      <h4>{finding.vulnerability_name.replaceAll('_', ' ')}</h4>
      <div className="finding-labels">
        <span className={`scanner-badge severity-${finding.severity.toLowerCase()}`}>{finding.severity} severity</span>
        <span className="scanner-badge">{finding.confidence} confidence</span>
      </div>
      <p className="finding-location">Line {finding.line_number} · {finding.cwe_id ?? 'CWE unavailable'}</p>
      <p className="finding-description">{finding.description}</p>
      {finding.evidence && (
        <div className="finding-evidence">
          <strong>Evidence</strong>
          <pre><code>{finding.evidence}</code></pre>
        </div>
      )}
    </div>
  )
}

interface ScanResultsProps {
  result: ScanResult | null
  loading: boolean
  error: string | null
  demo?: boolean
}

export function ScanResults({ result, loading, error, demo = false }: ScanResultsProps) {
  const metadata = result?.metadata

  return (
    <section className="scanner-panel results-panel" aria-labelledby="results-title">
      <div className="scanner-panel-heading">
        <h2 id="results-title">Security results</h2>
        {result && <span className={`scanner-badge scan-${result.outcome}`}>{demo ? 'Precomputed example' : outcomeLabels[result.outcome]}</span>}
      </div>

      {loading && (
        <div className="results-state" role="status">
          <span className="scanner-spinner" aria-hidden="true" />
          <h3>Analyzing Python source</h3>
          <p>Results will appear when the selected analysis finishes.</p>
        </div>
      )}
      {error && (
        <div className="results-state result-error" role="alert">
          <h3>Scan request failed</h3>
          <p>{error}</p>
        </div>
      )}
      {!loading && !error && !result && (
        <div className="results-state">
          <span className="results-icon" aria-hidden="true" />
          <h3>No scans yet</h3>
          <p>Add Python source and select Analyze code to review findings here.</p>
        </div>
      )}

      {result && metadata && (
        <div className="scanner-results">
          <div className="scan-summary" role="status">
            {result.outcome === 'partial' && <p>One engine failed. The completed engine’s results are available below.</p>}
            {result.outcome === 'failed' && <p>The requested analysis did not complete. Check the engine status below.</p>}
            {result.outcome === 'complete' && (
              <p>{result.findings.length === 0
                ? (demo ? 'This example has no findings for the selected mode.' : 'No findings were reported in this scan.')
                : `${result.findings.length} ${result.findings.length === 1 ? 'finding' : 'findings'} reported.`}</p>
            )}
          </div>
          <ul className="engine-status-list" aria-label="Analyzer status">
            {(['bandit', 'llm'] as const).map((engine) => {
              const report = result.engines[engine]
              if (!report) return null
              const status = Object.hasOwn(engineOutcomes, report.outcome)
                ? engineOutcomes[report.outcome]
                : 'Engine did not complete'
              return (
                <li key={engine}>
                  <strong>{engineNames[engine]}</strong>
                  <span>{demo ? 'Precomputed' : status}</span>
                  {report.latency_seconds !== null && <span>{seconds(report.latency_seconds)}</span>}
                </li>
              )
            })}
          </ul>
          {!demo && <dl className="scan-metadata">
            <div><dt>Total latency</dt><dd>{seconds(metadata.latency_seconds)}</dd></div>
            {metadata.usage && (
              <div><dt>Tokens</dt><dd>{metadata.usage.input_tokens} input · {metadata.usage.output_tokens} output
                {metadata.usage.cached_input_tokens > 0 && ` · ${metadata.usage.cached_input_tokens} cached`}</dd></div>
            )}
            {metadata.reported_cost_nanodollars !== null && (
              <div><dt>Reported cost</dt><dd>{dollars.format(metadata.reported_cost_nanodollars / 1e9)}</dd></div>
            )}
            {metadata.estimated_cost_nanodollars !== null && (
              <div><dt>Estimated cost</dt><dd>{dollars.format(metadata.estimated_cost_nanodollars / 1e9)}</dd></div>
            )}
            {metadata.returned_model && <div><dt>Model</dt><dd>{metadata.returned_model}</dd></div>}
            {metadata.prompt_version && <div><dt>Prompt version</dt><dd>{metadata.prompt_version}</dd></div>}
            {metadata.matching_rule_version && <div><dt>Matching rules</dt><dd>{metadata.matching_rule_version}</dd></div>}
          </dl>}

          {result.outcome === 'partial' && result.findings.length === 0 && (
            <p className="results-note">The completed engine reported no findings.</p>
          )}
          {result.findings.map((reference) => {
            const banditIndex = 'bandit_index' in reference ? reference.bandit_index : undefined
            const llmIndex = 'llm_index' in reference ? reference.llm_index : undefined
            const bandit = banditIndex === undefined ? undefined : result.engines.bandit?.findings?.[banditIndex]
            const llm = llmIndex === undefined ? undefined : result.engines.llm?.findings?.[llmIndex]
            const origin = reference.origin === 'shared' ? 'Shared finding'
              : reference.origin === 'bandit_only' ? 'Bandit only' : 'LLM only'
            return (
              <article className="finding-card" key={`${reference.origin}-${banditIndex ?? ''}-${llmIndex ?? ''}`}>
                <div className="finding-header">
                  <h3>{origin}</h3>
                  {reference.origin === 'shared' && (
                    <>
                      <span className="scanner-badge">{reference.match_reason === 'exact_cwe' ? 'Exact CWE match' : 'Related CWE match'}</span>
                      {reference.severity_disagreement && <span className="scanner-badge severity-medium">Severity differs</span>}
                    </>
                  )}
                </div>
                <div className={reference.origin === 'shared' ? 'finding-comparison' : undefined}>
                  {bandit && <FindingDetails finding={bandit} />}
                  {llm && <FindingDetails finding={llm} />}
                </div>
              </article>
            )
          })}
        </div>
      )}
    </section>
  )
}
