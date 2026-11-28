import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import { build, preview } from 'vite'
import { noticeFilename, writeThirdPartyNotices } from '../build-notices.mjs'

const root = dirname(fileURLToPath(import.meta.url))
const frontend = resolve(root, '..')
const output = resolve(frontend, 'dist-portfolio')
const html = ['index.html', 'scan/index.html', 'research/index.html', '404.html']
const fonts = ['instrument-serif', 'space-grotesk', 'inter', 'jetbrains-mono']
const publicAssets = [
  'brand/e-strokes.svg',
  ...fonts.flatMap(font => [`fonts/${font}.woff2`, `fonts/${font}-OFL.txt`]),
]
const researchAssets = [
  'sentra-research-report.pdf', 'figures/02-owasp-metrics.svg', 'figures/03-detection-matrix.svg',
]
const headers = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'X-Frame-Options': 'DENY',
}
const config = {
  configFile: false, root, publicDir: false, envDir: false, envPrefix: [],
  appType: 'mpa', plugins: [react()],
  build: {
    outDir: output, emptyOutDir: true, sourcemap: false, assetsInlineLimit: 0,
    rolldownOptions: { input: html.map(file => resolve(root, file)) },
  },
}

async function copy(source, targetRoot, target) {
  const destination = resolve(targetRoot, target)
  await mkdir(dirname(destination), { recursive: true })
  await copyFile(source, destination)
}

if (process.argv[2] === 'preview') {
  const server = await preview({
    ...config, preview: { host: '127.0.0.1', port: 4173, strictPort: true, headers },
  })
  server.printUrls()
} else {
  // Vite may only copy from this temporary directory of explicitly approved files.
  const assets = await mkdtemp(resolve(tmpdir(), 'sentra-public-'))
  try {
    for (const asset of publicAssets) await copy(resolve(frontend, 'public', asset), assets, asset)
    for (const asset of researchAssets) {
      await copy(resolve(frontend, '../research/report', asset), assets, `research/${asset}`)
    }
    await build({ ...config, publicDir: assets })
  } finally {
    await rm(assets, { recursive: true, force: true })
  }
  await writeFile(resolve(output, '_headers'), `/*\n${Object.entries(headers).map(([k, v]) => `  ${k}: ${v}\n`).join('')}`)
  await writeFile(resolve(output, '_redirects'), '/scan /scan/ 301\n/research /research/ 301\n')
  await writeThirdPartyNotices(output)
  const files = (await readdir(output, { recursive: true, withFileTypes: true }))
    .filter(file => file.isFile())
    .map(file => resolve(file.parentPath, file.name).slice(output.length + 1))
    .sort()
  const expected = new Set([
    ...html, ...publicAssets, ...researchAssets.map(file => `research/${file}`), '_headers', '_redirects', noticeFilename,
  ])
  for (const file of expected) {
    if (!files.includes(file)) throw new Error(`Missing portfolio asset: ${file}`)
  }
  for (const file of files) {
    if (expected.has(file)) continue
    if (!/^assets\/[\w-]+\.(css|js)$/.test(file)) throw new Error(`Unexpected portfolio asset: ${file}`)
    const contents = await readFile(resolve(output, file), 'utf8')
    if (/localhost|127\.0\.0\.1|\/api\/scan|OPENAI_API_KEY|llm_budget\.sqlite3|\.jsonl|https?:\/\/api\.openai\.com/i.test(contents)) {
      throw new Error(`Live or private content in public asset: ${file}`)
    }
  }
  console.log('Public build inventory:\n' + files.join('\n'))
}
