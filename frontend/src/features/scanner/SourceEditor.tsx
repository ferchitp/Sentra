import { useRef } from 'react'
import { MAX_SOURCE_BYTES } from '../../api/sentra'

interface SourceEditorProps {
  source: string
  byteCount: number
  disabled: boolean
  onChange: (source: string) => void
}

export function SourceEditor({ source, byteCount, disabled, onChange }: SourceEditorProps) {
  const gutter = useRef<HTMLPreElement>(null)
  const lines = Math.min(source.split(/\r\n?|\n/).length, MAX_SOURCE_BYTES + 1)
  const lineNumbers = Array.from({ length: lines }, (_, index) => index + 1).join('\n')
  const oversized = byteCount > MAX_SOURCE_BYTES

  return (
    <div>
      <label className="editor-label" htmlFor="python-source">Python source code</label>
      <div className="code-editor">
        <pre className="editor-gutter" aria-hidden="true" ref={gutter}>{lineNumbers}</pre>
        <textarea
          id="python-source"
          value={source}
          onChange={(event) => onChange(event.currentTarget.value)}
          onScroll={(event) => {
            if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop
          }}
          disabled={disabled}
          aria-describedby="source-size"
          aria-invalid={oversized || undefined}
          placeholder="Paste Python source here…"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          wrap="off"
          rows={10}
        />
      </div>
      <p id="source-size" className={oversized ? 'editor-count over-limit' : 'editor-count'}>
        {byteCount.toLocaleString('en-US')} / {MAX_SOURCE_BYTES.toLocaleString('en-US')} UTF-8 bytes
        {oversized && ' · Exceeds the 16 KiB limit'}
      </p>
    </div>
  )
}
