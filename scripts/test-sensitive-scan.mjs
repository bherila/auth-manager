#!/usr/bin/env node

/* global process, URL */

import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'

import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

const probeDirectory = 'client-data'
const probeFile = `${probeDirectory}/privacy-probe.json`
const contentProbeFile = 'sensitive-scan-probe.txt'
const provenanceProbeFile = 'sensitive-scan-provenance-probe.md'
const syntheticRepoReference = ['2025', 'website'].join('-')
const syntheticProvenance = ['private', 'monorepo'].join(' ')
const syntheticProvenanceContents = `Carved out of a ${syntheticProvenance} at ${syntheticRepoReference}.\n`
const syntheticCredential = ['sk', 'live', 'SyntheticValue1234567890'].join('_')
const syntheticEmail = ['billing', '@', 'customer', '.', 'com'].join('')
const syntheticContents = JSON.stringify({ syntheticCredential, syntheticEmail })

mkdirSync(probeDirectory, { recursive: true })
writeFileSync(probeFile, syntheticContents)
writeFileSync(contentProbeFile, syntheticContents)
writeFileSync(provenanceProbeFile, syntheticProvenanceContents)

try {
  execFileSync(process.execPath, ['scripts/scan-sensitive.mjs'], {
    encoding: 'utf8',
    stdio: 'pipe',
  })
  console.error('sensitive-scan test: expected the disclosure probe to fail')
  process.exitCode = 1
} catch (error) {
  const output = `${error.stdout ?? ''}${error.stderr ?? ''}`

  if (!output.includes('[private-data-file]')) {
    console.error('sensitive-scan test: private data path was not detected')
    process.exitCode = 1
  } else if (!output.includes('[stripe-live-credential]')) {
    console.error('sensitive-scan test: billing credential was not detected')
    process.exitCode = 1
  } else if (!output.includes('[non-test-email]')) {
    console.error('sensitive-scan test: client record was not detected')
    process.exitCode = 1
  } else if (output.includes(syntheticCredential) || output.includes(syntheticEmail)) {
    console.error('sensitive-scan test: finding output disclosed a matched value')
    process.exitCode = 1
  } else if (!output.includes('[private-repo-reference]')) {
    console.error('sensitive-scan test: private repository reference was not detected')
    process.exitCode = 1
  } else if (!output.includes('[repository-provenance]')) {
    console.error('sensitive-scan test: repository provenance narration was not detected')
    process.exitCode = 1
  } else {
    console.log('sensitive-scan test: disclosure probe rejected with redacted output')
  }
} finally {
  rmSync(probeDirectory, { recursive: true, force: true })
  rmSync(contentProbeFile, { force: true })
  rmSync(provenanceProbeFile, { force: true })
}

// Use a disposable index. Neither half of a partially staged edit should
// change what the scanner reports about the other half.
const cwd = mkdtempSync(path.join(tmpdir(), 'scan-index-'))
try {
  const scanner = fileURLToPath(new URL('./scan-sensitive.mjs', import.meta.url))
  const file = ' partially staged.txt'
  const target = path.join(cwd, file)
  const env = { ...process.env }
  delete env.GIT_INDEX_FILE
  delete env.GIT_DIR
  delete env.GIT_WORK_TREE
  const options = { cwd, env, encoding: 'utf8' }
  execFileSync('git', ['init', '-q'], options)
  writeFileSync(target, syntheticContents)
  execFileSync('git', ['add', '--', file], options)
  writeFileSync(target, 'clean')
  const rejected = spawnSync(process.execPath, [scanner, '--staged'], options)
  assert.equal(rejected.status, 1)
  assert.ok(rejected.stderr.includes('[non-test-email]'))
  assert.ok(!rejected.stderr.includes(syntheticEmail))
  execFileSync('git', ['add', '--', file], options)
  writeFileSync(target, syntheticContents)
  execFileSync(process.execPath, [scanner, '--staged'], options)
} finally {
  rmSync(cwd, { recursive: true, force: true })
}
