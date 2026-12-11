#!/usr/bin/env node
// Refuse a tarball that ships what it must not, or would install broken.
//
// Runs `npm pack --dry-run --json` in the current directory (after the build) and
// fails if the file list holds:
//   - tests or test helpers: __tests__/, *.test.*, *.spec.*, fixtures
//   - environment or key material: .env*, .npmrc, *.pem, *.key, *.p12, *.pfx, id_rsa...
// or if a dependency range is still `workspace:`/`link:`/`file:`, or if an
// `exports` target is not in the tarball.
//
// Usage: node .github/scripts/check-tarball.mjs
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

const FORBIDDEN = [
  [/(^|\/)__tests__(\/|$)/, 'a test directory'],
  [/\.(test|spec)\.[cm]?[jt]sx?$/, 'a test file'],
  [/(^|\/)(__)?fixtures?(__)?(\/|$)/, 'a test fixture'],
  [/(^|\/)\.env(\.|$)/, 'an environment file'],
  [/(^|\/)\.npmrc$/, 'an npm config (may hold a token)'],
  [/\.(pem|key|p12|pfx|jks|keystore)$/i, 'key material'],
  [/(^|\/)id_(rsa|ecdsa|ed25519)(\.pub)?$/, 'an SSH key'],
]

const [report] = JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json'], { encoding: 'utf8' }))
const files = report.files.map((f) => f.path)
const problems = []

for (const f of files) {
  for (const [re, what] of FORBIDDEN) if (re.test(f)) problems.push(`${f}: ${what}`)
}

const pkg = JSON.parse(readFileSync('package.json', 'utf8'))
for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
  for (const [name, range] of Object.entries(pkg[field] ?? {})) {
    if (/^(workspace|link|file):/.test(range)) problems.push(`${field}.${name} is "${range}"`)
  }
}

const targets = []
const walk = (v) => (typeof v === 'string' ? targets.push(v) : v && Object.values(v).forEach(walk))
walk(pkg.exports ?? pkg.main)
const have = new Set(files)
for (const t of targets) if (!have.has(t.replace(/^\.\//, ''))) problems.push(`export target ${t} is not in the tarball`)

console.log(files.sort().join('\n'))
if (problems.length) {
  console.error(`\n✗ ${report.id} must not be published:\n  - ${problems.join('\n  - ')}`)
  process.exit(1)
}
console.log(`\n✓ ${report.id}: ${files.length} files, ${report.size} bytes packed; no tests, env or key files; ${targets.length} export targets present`)
