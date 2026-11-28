import { Brand, LandingPage } from './LandingPage'

export function App() {
  if (window.location.pathname.replace(/\/$/, '') !== '/scan') {
    return <LandingPage />
  }

  return (
    <>
      <header className="site-header">
        <div className="container"><Brand /></div>
      </header>
      <main className="container scanner-reservation">
        <h1>Scanner dashboard</h1>
        <p>The interactive dashboard is planned for the next stage.</p>
        <a href="/">Return to overview</a>
      </main>
    </>
  )
}
