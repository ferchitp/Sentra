import { Brand } from '../Brand'

export function PortfolioHeader() {
  return (
    <header className="landing-header">
      <div className="landing-width header-layout">
        <Brand />
        <nav className="landing-nav portfolio-nav" aria-label="Portfolio navigation">
          <a href="/">Overview</a>
          <a href="/research/">Research</a>
          <a href="/scan/">Scanner demo</a>
        </nav>
      </div>
    </header>
  )
}
