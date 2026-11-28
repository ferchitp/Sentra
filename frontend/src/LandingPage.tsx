import { Brand } from './Brand'
import './landing.css'

const sectionLinks = [
  ['Technology', 'technology'],
  ['How it works', 'workflow'],
  ['Research', 'research'],
  ['About', 'about'],
] as const

const technologies = [
  {
    className: 'static',
    name: 'Bandit',
    description: 'Scan Python for known risky patterns with a local static analyzer. Review each finding at the line where it was reported.',
    label: 'Local analysis',
  },
  {
    className: 'model',
    name: 'LLM reviewer',
    description: 'Review code in context with a cloud-based model. Sentra checks the structure of each finding and verifies quoted evidence against the cited line.',
    label: 'Cloud analysis · opt-in',
  },
  {
    className: 'hybrid',
    name: 'Hybrid analysis',
    description: 'Run both engines independently, then match related reports. Compare where the engines agree and where their ratings differ.',
    label: 'Combined analysis · opt-in',
  },
] as const

const workflow = [
  ['Submit Python', 'Paste a Python snippet or file contents into the scanner. Sentra analyzes the source as text.'],
  ['Choose an analysis mode', 'Start with local Bandit analysis. LLM and Hybrid require consent before sending source to OpenAI.'],
  ['Review the evidence', 'Inspect the reported lines, severity, confidence, and CWE identifiers. Compare original engine reports in Hybrid mode.'],
] as const

function AnalysisFlow() {
  return (
    <figure
      className="analysis-flow"
      aria-label="Python source goes independently to Bandit and the LLM reviewer. Their reports go to local hybrid matching."
    >
      <div className="flow-inner" aria-hidden="true">
        <div className="flow-label"><span />Analysis flow</div>
        <div className="source-card">
          <div className="source-card-header">
            <span className="file-icon" /> settings.py
            <span className="source-language">Python</span>
          </div>
          <div className="source-code">
            <div><span>1</span><code><b>from</b> os <b>import</b> getenv</code></div>
            <div><span>2</span><code /></div>
            <div><span>3</span><code><b>def</b> <strong>load_settings</strong>():</code></div>
            <div><span>4</span><code>{'    '}<b>return</b> getenv(<em>"ENV"</em>)</code></div>
          </div>
        </div>
        <div className="flow-branch" />
        <div className="flow-engines">
          <div><span className="flow-symbol static" /><span>Bandit<small>Static rules</small></span></div>
          <div><span className="flow-symbol model" /><span>LLM reviewer<small>Code context</small></span></div>
        </div>
        <div className="flow-branch reverse" />
        <div className="flow-match"><span className="flow-symbol hybrid" />Hybrid matching</div>
      </div>
    </figure>
  )
}

export function LandingPage({ portfolio = false }: { portfolio?: boolean }) {
  const scannerHref = portfolio ? '/scan/' : '/scan'
  return (
    <div className="landing" id="top">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <header className="landing-header">
        <div className="landing-width header-layout">
          <Brand />
          <nav className="landing-nav" aria-label="Main navigation">
            {sectionLinks.map(([label, anchor]) => <a key={anchor} href={`#${anchor}`}>{label}</a>)}
          </nav>
          <a className="landing-button header-button" href={scannerHref}>Open scanner</a>
        </div>
      </header>

      <main id="main-content">
        <section className="landing-hero" aria-labelledby="hero-title">
          <div className="landing-width hero-layout">
            <div className="hero-copy">
              <p className="section-label">Security analysis for Python</p>
              <h1 id="hero-title">Trust every <span>line.</span></h1>
              <p className="hero-description">
                Review Python with static rules, contextual AI analysis, or both.
                See where a finding comes from and what the code shows.
              </p>
              <div className="hero-actions">
                <a className="landing-button primary-button" href={scannerHref}>Open scanner</a>
                <a className="landing-button quiet-button" href="#workflow">See how it works</a>
              </div>
            </div>
            <AnalysisFlow />
          </div>
        </section>

        <section className="landing-section technology-section" id="technology" aria-labelledby="technology-title">
          <div className="landing-width">
            <div className="section-intro">
              <div>
                <p className="section-label">Technology</p>
                <h2 id="technology-title">Three ways to review your code.</h2>
              </div>
              <p>Choose a mode based on the kind of review you need and where the source can be processed.</p>
            </div>
            <div className="technology-grid">
              {technologies.map((tech) => (
                <article className="technology-card" key={tech.name}>
                  <span className={`technology-icon ${tech.className}`} aria-hidden="true" />
                  <h3>{tech.name}</h3>
                  <p>{tech.description}</p>
                  <span className="technology-label">{tech.label}</span>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="landing-section workflow-section" id="workflow" aria-labelledby="workflow-title">
          <div className="landing-width">
            <p className="section-label">How it works</p>
            <h2 id="workflow-title">From source to evidence.</h2>
            <ol className="workflow-grid">
              {workflow.map(([title, description], index) => (
                <li key={title}>
                  <span className="step-index" aria-hidden="true">0{index + 1}</span>
                  <h3>{portfolio && index === 0 ? 'Choose an example' : title}</h3>
                  <p>{portfolio && index === 0 ? 'Use a built-in synthetic Python example. The demo accepts no source submissions.' :
                    portfolio && index === 1 ? 'Switch between precomputed Bandit, LLM, and Hybrid views.' : description}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        <section className="landing-section research-section" id="research" aria-labelledby="research-title">
          <div className="landing-width research-layout">
            <div>
              <p className="section-label">Research</p>
              <h2 id="research-title">Does combining analyzers improve detection?</h2>
              <p>
                Sentra explores whether traditional static analysis and an LLM reviewer
                detect Python vulnerabilities more effectively when their findings are combined.
              </p>
            </div>
            <div className="research-panel">
              <h3>{portfolio ? 'Exploratory pilot' : 'Planned comparison'}</h3>
              <ul>
                <li>Bandit only</li>
                <li>LLM only</li>
                <li>Hybrid analysis</li>
              </ul>
              {portfolio ? (
                <>
                  <p>Hybrid detected three of five OWASP findings. All modes missed both labeled OAuthLib comparisons.</p>
                  <a className="landing-button quiet-button" href="/research/">Explore the research</a>
                </>
              ) : (
                <p>Each approach will be evaluated on the same labeled inputs. Formal evaluation results are pending.</p>
              )}
            </div>
          </div>
        </section>

        <section className="landing-section about-section" id="about" aria-labelledby="about-title">
          <div className="landing-width about-layout">
            <div>
              <p className="section-label">About Sentra</p>
              <h2 id="about-title">Built for review and reproducible research.</h2>
            </div>
            <div className="about-copy">
              <p>
                Sentra is a Python security research prototype. It keeps the original
                reports from each analyzer so reviewers can trace findings back to their
                source and compare disagreements.
              </p>
              <p>
                Submitted code is analyzed without being executed. Findings are potential
                issues that need review in the context of the application.
              </p>
            </div>
          </div>
        </section>

        <section className="landing-callout" aria-labelledby="callout-title">
          <div className="landing-width callout-layout">
            <div>
              <h2 id="callout-title">{portfolio ? 'Explore the scanner demo.' : 'Start with a local scan.'}</h2>
              <p>{portfolio ? 'Compare precomputed results on synthetic Python examples.' : 'Use Bandit to check Python source on your machine.'}</p>
            </div>
            <a className="landing-button callout-button" href={scannerHref}>Open scanner</a>
          </div>
        </section>
      </main>

      <footer className="landing-footer">
        <div className="landing-width footer-layout">
          <Brand />
          <p>Python security analysis research prototype</p>
          <nav aria-label="Footer navigation">
            <a href="#research">Research</a>
            <a href="#about">About</a>
            <a href={scannerHref}>Scanner</a>
          </nav>
        </div>
      </footer>
    </div>
  )
}
