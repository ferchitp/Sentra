import { createRoot } from 'react-dom/client'
import { LandingPage } from '../LandingPage'
import '../styles.css'
import '../features/scanner/scanner.css'
import './portfolio.css'
import { DemoScanner } from './DemoScanner'
import { PortfolioHeader } from './PortfolioHeader'
import { ResearchPage } from './ResearchPage'

const root = document.getElementById('root')
if (!root) throw new Error('Sentra mount point is missing.')

const route = window.location.pathname.replace(/\/+$/, '').replace(/\/index\.html$/, '')

createRoot(root).render(
  route === '' ? <LandingPage portfolio /> :
  route === '/research' ? <ResearchPage /> :
  route === '/scan' ? <DemoScanner /> :
  <>
    <PortfolioHeader />
    <main className="landing-width portfolio-results">
      <h1>Page not found</h1>
      <a href="/">Return to the overview</a>
    </main>
  </>,
)
