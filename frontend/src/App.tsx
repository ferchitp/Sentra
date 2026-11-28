import { LandingPage } from './LandingPage'
import { ScannerPage } from './features/scanner/ScannerPage'

export function App() {
  if (window.location.pathname.replace(/\/$/, '') !== '/scan') {
    return <LandingPage />
  }

  return <ScannerPage />
}
