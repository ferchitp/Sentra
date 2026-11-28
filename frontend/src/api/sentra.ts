import type { AnalysisMode } from '../features/scanner/analysisMode'

export const MAX_SOURCE_BYTES = 16 * 1024
export const PAID_RETRY_WINDOW_MS = 5 * 60 * 1000

type EngineName = 'bandit' | 'llm'
type Rating = 'LOW' | 'MEDIUM' | 'HIGH' | 'UNDEFINED'
type Outcome = 'complete' | 'partial' | 'failed'

export interface Finding {
  vulnerability_name: string
  description: string
  severity: Rating
  confidence: Rating
  line_number: number
  cwe_id: string | null
  analysis_source: EngineName
  evidence: string | null
}

export interface EngineResult {
  outcome: string
  latency_seconds: number | null
  findings: Finding[] | null
}

type FindingReference =
  | { origin: 'bandit_only'; bandit_index: number }
  | { origin: 'llm_only'; llm_index: number }
  | {
      origin: 'shared'
      bandit_index: number
      llm_index: number
      match_reason: 'exact_cwe' | 'related_cwe'
      severity_disagreement: boolean
    }

export interface ScanResult {
  mode: AnalysisMode
  outcome: Outcome
  engines: Record<EngineName, EngineResult | null>
  findings: FindingReference[]
  metadata: {
    latency_seconds: number
    returned_model: string | null
    prompt_version: string | null
    matching_rule_version: string | null
    usage: { input_tokens: number; output_tokens: number; cached_input_tokens: number } | null
    estimated_cost_nanodollars: number | null
    reported_cost_nanodollars: number | null
  }
}

const errors: Readonly<Record<string, string>> = {
  scan_in_progress: 'This scan is still running. Wait a moment and retry the same submission.',
  scan_capacity_exhausted: 'The backend is busy. Wait a moment and try again.',
  idempotency_cache_full: 'The backend retry cache is full. Wait a few minutes before starting another cloud scan.',
  idempotency_conflict: 'This retry key belongs to different input. Change the source or analysis mode before retrying.',
  source_too_large: 'The Python source exceeds 16 KiB. Shorten it and try again.',
  request_too_large: 'The request exceeds the backend size limit. Shorten the source and try again.',
  invalid_request: 'The backend rejected this submission. Check the source and analysis mode.',
  scan_execution_failed: 'The backend could not complete this scan.',
}

function apiOrigin() {
  const url = new URL(import.meta.env.VITE_SENTRA_API_URL || 'http://127.0.0.1:8000')
  if (
    url.protocol !== 'http:' ||
    !['127.0.0.1', 'localhost'].includes(url.hostname) ||
    url.username || url.password || url.pathname !== '/' || url.search || url.hash
  ) {
    throw new Error('Sentra requires a local FastAPI address.')
  }
  return url.origin
}

const fetchOptions = { cache: 'no-store', credentials: 'omit', redirect: 'error' } as const

export async function checkBackend(signal?: AbortSignal) {
  const response = await fetch(`${apiOrigin()}/health`, { ...fetchOptions, signal })
  return response.ok && (await response.json()).status === 'ok'
}

export async function scanSource(source: string, mode: AnalysisMode, key?: string): Promise<ScanResult> {
  let response: Response
  try {
    response = await fetch(`${apiOrigin()}/api/scan`, {
      ...fetchOptions,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(key ? { 'Idempotency-Key': key } : {}),
      },
      body: JSON.stringify({ source, mode }),
    })
  } catch {
    throw new Error('Could not reach the scan endpoint. Check the local backend and try again.')
  }

  const data: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const code = isRecord(data) && typeof data.error === 'string' ? data.error : ''
    const message = Object.hasOwn(errors, code) ? errors[code] : response.status === 413
      ? errors.request_too_large
      : 'The backend could not accept this scan. Check its status and try again.'
    throw new Error(message)
  }
  if (!isScanResult(data, mode)) {
    throw new Error('The backend returned an unreadable scan result.')
  }
  return data
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isNonnegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function isLatency(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
}

function isNullableString(value: unknown) {
  return value === null || typeof value === 'string'
}

function isFinding(value: unknown, engine: EngineName) {
  return isRecord(value) &&
    typeof value.vulnerability_name === 'string' && typeof value.description === 'string' &&
    typeof value.severity === 'string' && ['LOW', 'MEDIUM', 'HIGH', 'UNDEFINED'].includes(value.severity) &&
    typeof value.confidence === 'string' && ['LOW', 'MEDIUM', 'HIGH', 'UNDEFINED'].includes(value.confidence) &&
    isNonnegativeInteger(value.line_number) && value.line_number > 0 &&
    value.analysis_source === engine && isNullableString(value.cwe_id) && isNullableString(value.evidence)
}

function isEngineResult(value: unknown, engine: EngineName): value is EngineResult {
  return isRecord(value) && typeof value.outcome === 'string' &&
    (value.latency_seconds === null || isLatency(value.latency_seconds)) &&
    (value.outcome === 'success'
      ? Array.isArray(value.findings) && value.findings.every((finding) => isFinding(finding, engine))
      : value.findings === null)
}

function isScanResult(value: unknown, mode: AnalysisMode): value is ScanResult {
  if (!isRecord(value) || value.mode !== mode || !isRecord(value.engines) ||
      !Array.isArray(value.findings) || !isRecord(value.metadata)) return false

  const { bandit, llm } = value.engines
  if (mode === 'llm' ? bandit !== null : !isEngineResult(bandit, 'bandit')) return false
  if (mode === 'bandit' ? llm !== null : !isEngineResult(llm, 'llm')) return false
  const banditResult = isEngineResult(bandit, 'bandit') ? bandit : null
  const llmResult = isEngineResult(llm, 'llm') ? llm : null
  const expected = [banditResult, llmResult].filter(Boolean).length
  const successes = [banditResult, llmResult].filter((engine) => engine?.outcome === 'success').length
  const outcome = successes === expected ? 'complete' : successes > 0 ? 'partial' : 'failed'
  if (value.outcome !== outcome) return false

  const metadata = value.metadata
  if (!isLatency(metadata.latency_seconds) ||
      !['returned_model', 'prompt_version', 'matching_rule_version'].every((field) => isNullableString(metadata[field])) ||
      !['estimated_cost_nanodollars', 'reported_cost_nanodollars'].every((field) =>
        metadata[field] === null || isNonnegativeInteger(metadata[field]))) return false
  if (metadata.usage !== null && (!isRecord(metadata.usage) ||
      !isNonnegativeInteger(metadata.usage.input_tokens) || !isNonnegativeInteger(metadata.usage.output_tokens) ||
      !isNonnegativeInteger(metadata.usage.cached_input_tokens) ||
      metadata.usage.cached_input_tokens > metadata.usage.input_tokens)) return false

  const banditCount = banditResult?.findings?.length ?? 0
  const llmCount = llmResult?.findings?.length ?? 0
  const banditIndices = new Set<number>()
  const llmIndices = new Set<number>()
  for (const ref of value.findings) {
    if (!isRecord(ref) ||
        (ref.origin !== 'bandit_only' && ref.origin !== 'llm_only' && ref.origin !== 'shared')) return false
    if (ref.origin !== 'llm_only') {
      if (!isNonnegativeInteger(ref.bandit_index) || ref.bandit_index >= banditCount ||
          banditIndices.has(ref.bandit_index)) return false
      banditIndices.add(ref.bandit_index)
    }
    if (ref.origin !== 'bandit_only') {
      if (!isNonnegativeInteger(ref.llm_index) || ref.llm_index >= llmCount || llmIndices.has(ref.llm_index)) return false
      llmIndices.add(ref.llm_index)
    }
    if (ref.origin === 'shared' && (
      (ref.match_reason !== 'exact_cwe' && ref.match_reason !== 'related_cwe') ||
      typeof ref.severity_disagreement !== 'boolean'
    )) return false
  }
  return banditIndices.size === banditCount && llmIndices.size === llmCount
}
