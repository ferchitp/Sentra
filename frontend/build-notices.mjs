import { readFile, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const noticeFilename = 'THIRD_PARTY_NOTICES.txt'

export async function writeThirdPartyNotices(output) {
  const packages = [
    ['react', 'LICENSE'],
    ['react-dom', 'LICENSE'],
    ['scheduler', 'LICENSE'],
    ['vite', 'LICENSE.md'],
    ['rolldown', 'LICENSE'],
  ]
  const licenses = await Promise.all(packages.map(async ([name, filename]) => {
    const directory = new URL(`./node_modules/${name}/`, import.meta.url)
    const { version } = JSON.parse(await readFile(new URL('package.json', directory), 'utf8'))
    const fullText = await readFile(new URL(filename, directory), 'utf8')
    // Only Vite's browser polyfill ships; the Node tool's bundled licenses are separate.
    const license = name === 'vite' ? fullText.split('# Licenses of bundled dependencies')[0] : fullText
    return `${name} ${version}\n\n${license.trim()}`
  }))
  const heading = 'Sentra frontend third-party notices\n\n' +
    'Font copyright and license texts are available in fonts/*-OFL.txt.'
  const apache = await readFile(new URL('../LICENSE', import.meta.url), 'utf8')
  const sentra = 'Sentra original implementation — Apache-2.0. Research and branding are reserved separately.'
  await writeFile(resolve(output, noticeFilename), [heading, ...licenses, sentra, apache.trim()].join('\n\n') + '\n')
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await writeThirdPartyNotices(fileURLToPath(new URL('./dist/', import.meta.url)))
}
