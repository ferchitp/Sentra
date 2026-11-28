# Sentra static portfolio · Cloudflare Pages

The public static site is [Sentra](https://sentra-lab.pages.dev/), deployed
from portfolio checkpoint `7f723577e48a7270a4faf0691ca1cfa70cd91b9f`.
The local scanner remains available through the existing Vite entry point
and local FastAPI configuration.

The production license-notice update was verified on November 28, 2026.
[Deployment 4db90ac9](https://4db90ac9.sentra-lab.pages.dev/) adds
[the software license notices](https://sentra-lab.pages.dev/THIRD_PARTY_NOTICES.txt).
The original public pages, script, stylesheet, fonts, logo, figures, and
research PDF matched the previous deployment byte for byte.

| Setting | Value |
|---|---|
| Pages plan | Free |
| Pages project | `sentra-lab` |
| Publish method | Direct Upload from a local build |
| Project root | Sentra repository root |
| Node version tested | 24.21.0 |
| Install | `npm --prefix frontend ci` |
| Build | `npm --prefix frontend run build:portfolio` |
| Output directory | `frontend/dist-portfolio` |
| Local preview | `npm --prefix frontend run preview:portfolio` |
| Hosting estimate | $0 on Pages Free with default `.pages.dev` domain and no Functions |
| Model requests | Zero |
| Environment variables and secrets | None |

Direct Upload publishes prebuilt assets and requires no private GitHub
repository connection. It does not later switch to Git integration
within the same Pages project.
[Cloudflare Direct Upload](https://developers.cloudflare.com/pages/get-started/direct-upload/) · [Free plan limits](https://developers.cloudflare.com/pages/platform/limits/)

## Routes and security

The build emits separate HTML entry documents for `/`, `/research/`,
and `/scan/`. The redirect file maps the no-slash research and demo
URLs to their canonical routes, and `404.html` handles unmatched paths.
The static content security policy blocks network connections and form
submissions and limits scripts, styles, images, and fonts to the site
itself. It denies framing and prohibits camera, microphone, and location
permissions. The same headers are applied in the local preview and were
verified on Cloudflare after publication.
[Cloudflare Pages routing](https://developers.cloudflare.com/pages/configuration/serving-pages/) · [Headers](https://developers.cloudflare.com/pages/configuration/headers/)

The public entry imports precomputed demo data and rendering components.
It does not import the live scanner or API client at runtime. The demo
has a read-only source display and fixed synthetic examples. It sends
no source and runs no Python. The research visuals and PDF are copied
byte-for-byte from the approved report. Links in the PDF to the private
repository still require repository access.

## Public output inventory

These are the only files in the approved build output. Bundle hashes
may change on a rebuild. The build prints the current inventory and
rejects unrecognized paths. Cloudflare consumes the two edge configuration
files when it serves the site.

```text
404.html
THIRD_PARTY_NOTICES.txt
_headers
_redirects
assets/main-CHXU6Bl_.js
assets/main-CWQ0_Hnh.css
brand/e-strokes.svg
fonts/instrument-serif-OFL.txt
fonts/instrument-serif.woff2
fonts/inter-OFL.txt
fonts/inter.woff2
fonts/jetbrains-mono-OFL.txt
fonts/jetbrains-mono.woff2
fonts/space-grotesk-OFL.txt
fonts/space-grotesk.woff2
index.html
research/figures/02-owasp-metrics.svg
research/figures/03-detection-matrix.svg
research/index.html
research/sentra-research-report.pdf
scan/index.html
```

The allowlist only copies the wordmark, fonts and licensing notices,
two figures, and the PDF. The build also generates the frontend software license notices at `/THIRD_PARTY_NOTICES.txt`. Backend code, credentials, environment files,
raw research data, budget ledgers, journals, source maps, repository
metadata, and other internal project files are outside the output.

## Deployment checklist for approved updates

1. Check out the approved static portfolio checkpoint and run the install,
   test, and portfolio build commands from the repository root. Review
   the emitted inventory.
2. Start the local preview. Check the landing page, scanner example controls,
   research charts, PDF, and a direct reload of both nested pages.
3. In Cloudflare, open the existing `sentra-lab` Pages project and create
   a production deployment. Upload only `frontend/dist-portfolio`. Leave the GitHub repository private and
   leave environment variables, Functions, and paid services unconfigured.
4. On the resulting HTTPS `.pages.dev` URL, verify routes with and
   without trailing slashes, 404 handling, headers, PDF access, and no
   network calls during demo interactions.
5. Verify the portfolio on desktop and mobile. Record the URL and
   deployed Git checkpoint. Retain the previous known-good build for
   rollback when updating the site.
