import './brand.css'

export function Brand() {
  return (
    <a className="sentra-brand" href="/" aria-label="Sentra home">
      <span className="sentra-mark" aria-hidden="true"><span /></span>
      <img className="sentra-wordmark" src="/brand/e-strokes.svg" alt="" width="90" height="20" />
    </a>
  )
}
