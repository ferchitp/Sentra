# Third-party notices

| Material | Terms and notices |
|---|---|
| React, React DOM, and Scheduler in frontend distributions | MIT. The build generates `THIRD_PARTY_NOTICES.txt` from the complete license texts in the resolved package versions. [React upstream](https://github.com/facebook/react/blob/main/LICENSE) |
| Vite browser polyfill and Rolldown bundler helpers | MIT. Their license texts are included in the generated frontend notice. [Vite](https://github.com/vitejs/vite/blob/main/LICENSE) · [Rolldown](https://github.com/rolldown/rolldown/blob/main/LICENSE) |
| Instrument Serif | SIL Open Font License 1.1. [Copyright and license](frontend/public/fonts/instrument-serif-OFL.txt) |
| Space Grotesk | SIL Open Font License 1.1. [Copyright and license](frontend/public/fonts/space-grotesk-OFL.txt) |
| Inter | SIL Open Font License 1.1. [Copyright and license](frontend/public/fonts/inter-OFL.txt) |
| JetBrains Mono | SIL Open Font License 1.1. [Copyright and license](frontend/public/fonts/jetbrains-mono-OFL.txt) |
| OAuthLib excerpts used in the held-out pilot | BSD 3-Clause. [Copyright and license](research/datasets/held_out/real_world/oauthlib-cve-2026-49265/LICENSE) |
| OWASP BenchmarkPython inputs | [Pinned provenance and license](research/datasets/held_out/pilot_manifest.json). Full inputs are obtained from upstream for provenance checks and are excluded from the site bundle. |

The repository declares other development and runtime dependencies in [the Python requirements](backend/requirements.txt) and [the npm lockfile](frontend/package-lock.json). They are installed separately and retain their upstream licenses.
