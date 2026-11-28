import { PortfolioHeader } from './PortfolioHeader'

const report = '/research/sentra-research-report.pdf'

export function ResearchPage() {
  return (
    <div className="landing">
      <a className="skip-link" href="#research-main">Skip to research</a>
      <PortfolioHeader />
      <main id="research-main">
        <section className="landing-section research-section">
          <div className="landing-width portfolio-intro">
            <p className="section-label">Exploratory study · 12 cases</p>
            <h1>Can combining analyzers improve detection?</h1>
            <p>Sentra evaluated Bandit-only, LLM-only, and Hybrid on the same Python inputs. Hybrid used the two original captures, with no additional model request.</p>
            <a className="landing-button primary-button" href={report}>Read the research report (PDF)</a>
          </div>
        </section>
        <section className="landing-section technology-section" aria-labelledby="owasp-results">
          <div className="landing-width portfolio-results">
            <h2 id="owasp-results">OWASP benchmark results</h2>
            <p>On ten cases, Hybrid detected three of five labeled occurrences. Bandit detected one and the LLM detected two. The gain came from complementary detections, with zero shared Hybrid matches.</p>
            <figure>
              <img src="/research/figures/02-owasp-metrics.svg" width="492" height="219" alt="OWASP precision, recall, and F1 for Bandit, LLM, and Hybrid. Values are listed in the table below." />
              <figcaption>Finding-level metrics under the frozen scope. Exact and related-CWE scoring gave identical results.</figcaption>
            </figure>
            <table className="portfolio-table">
              <caption>OWASP finding-level metrics</caption>
              <thead><tr><th scope="col">Mode</th><th scope="col">Precision</th><th scope="col">Recall</th><th scope="col">F1</th></tr></thead>
              <tbody>
                <tr><th scope="row">Bandit</th><td>1.000</td><td>0.200</td><td>0.333</td></tr>
                <tr><th scope="row">LLM</th><td>0.500</td><td>0.400</td><td>0.444</td></tr>
                <tr><th scope="row">Hybrid</th><td>0.600</td><td>0.600</td><td>0.600</td></tr>
              </tbody>
            </table>
          </div>
        </section>
        <section className="landing-section about-section" aria-labelledby="oauthlib-results">
          <div className="landing-width portfolio-results">
            <h2 id="oauthlib-results">OAuthLib advisory pair</h2>
            <p>Bandit, the LLM, and Hybrid all missed both labeled CWE-208 occurrences in the affected excerpt. All three returned no findings for the scoped fixed excerpt.</p>
            <figure>
              <img src="/research/figures/03-detection-matrix.svg" width="492" height="236" alt="Five OWASP occurrences and two OAuthLib occurrences. Bandit hit only OWASP 00114. The LLM hit 00064 and 00258. Hybrid hit those three together. All other entries were misses." />
              <figcaption>All seven labeled occurrences. OWASP and OAuthLib are separate evaluation groups.</figcaption>
            </figure>
            <h2>What the study can show</h2>
            <p>The benchmark cases are public and share templates. The study used one model pass, one real-world advisory pair, and scoped negatives. Ten LLM alerts fell outside the scoring scope. The results describe this sample and leave production readiness and broader real-world effectiveness unestablished.</p>
            <a className="landing-button callout-button" href={report}>Read the research report (PDF)</a>
          </div>
        </section>
      </main>
    </div>
  )
}
