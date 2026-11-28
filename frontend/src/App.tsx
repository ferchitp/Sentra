import { useState } from 'react'
import { AnalysisModePicker } from './features/scanner/AnalysisModePicker'
import type { AnalysisMode } from './features/scanner/analysisMode'

export function App() {
  const [mode, setMode] = useState<AnalysisMode>('bandit')

  return (
    <>
      <header className="site-header">
        <div className="container">Sentra</div>
      </header>
      <main className="container exercise">
        <h1>Scanner setup</h1>
        <section className="panel" aria-label="Scanner configuration">
          <AnalysisModePicker value={mode} onChange={setMode} />
          <p>Selected mode: <output>{mode}</output></p>
        </section>
      </main>
    </>
  )
}
