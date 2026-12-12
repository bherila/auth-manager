#!/usr/bin/env node

/* global process */

/**
 * Privacy guard for a repository that may become public.
 *
 * Findings print only file, line, and rule names. The matched value is never
 * echoed because CI logs can become public too.
 */

import { execFileSync } from 'node:child_process'
import { readFileSync, statSync } from 'node:fs'
import path from 'node:path'

const SKIP_DIRS = new Set(['node_modules', 'vendor', '.git', 'build', 'coverage'])
const SKIP_FILES = new Set(['composer.lock', 'pnpm-lock.yaml', 'scripts/scan-sensitive.mjs'])
const SKIP_EXTENSIONS = new Set([
  '.gif', '.ico', '.jpeg', '.jpg', '.png', '.svg', '.webp',
  '.eot', '.ttf', '.woff', '.woff2',
])
const FORBIDDEN_EXTENSIONS = new Set([
  '.bak', '.csv', '.db', '.doc', '.docx', '.dump', '.eml', '.mbox',
  '.ndjson', '.ofx', '.pdf', '.qbo', '.qfx', '.sql', '.sqlite', '.sqlite3',
  '.tsv', '.xls', '.xlsx', '.zip',
])
const FORBIDDEN_PATHS = [
  /^(?:backups?|billing-data|client-data|data|dumps?|exports?|production-data)\//i,
  /^database\/(?:backups?|dumps?)\//i,
  /^storage\/app\/(?:private|uploads?)\/(?!\.gitignore$)/i,
]

const RULES = [
  {
    // A public repository must not map the private estate it shares
    // infrastructure with. These strings are not secrets, but together they
    // tell a reader which private repositories exist and how to find them.
    //
    // Only the GitHub path is forbidden, never a bare product name: a private
    // repository and a public product can share a word, and forbidding the
    // word would make the product's own name unwritable here.
    //
    // `mcp-laravel-bridge` is deliberately NOT matched yet. It is a private
    // repository named in two public composer manifests as a hard `require`
    // over SSH, which is a structural problem rather than a stray string:
    // those repositories cannot be built by anyone outside the account. Add it
    // to this pattern once the dependency is published, vendored, or removed.
    name: 'private-repo-reference',
    pattern: /\b2025-website\b|github\.com[/:]bherila\/(?:2025-website|planfina)\b/gi,
  },
  {
    // Provenance narration. Phrased narrowly on purpose: a bare "extracted
    // from" is ordinary English about parsed documents, so only the framings
    // that describe this repository's own origin are matched.
    name: 'repository-provenance',
    pattern: /\bprivate monorepo\b|\bformerly part of\b|\bpredecessor repo(?:sitory)?\b|\bextracted from (?:a|the) (?:private|monorepo)\b|\bmoved out of the monorepo\b/gi,
  },
  {
    name: 'us-ssn',
    pattern: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    name: 'payment-card-number',
    pattern: /\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b/g,
  },
  {
    name: 'bank-account-label',
    pattern: /\b(?:bank|routing|account)[ _-]?(?:number|no|id)\b[^A-Za-z0-9]{0,4}[A-Z0-9]{6,17}\b/gi,
  },
  {
    name: 'tax-identifier',
    pattern: /\b(?:ein|tax(?:payer)?[ _-]?id(?:entification)?(?:[ _-]?(?:number|no))?)\b[^A-Za-z0-9]{0,6}\d{2}-\d{7}\b/gi,
  },
  {
    name: 'stripe-live-credential',
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
  },
  {
    name: 'stripe-webhook-secret',
    pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/g,
  },
  {
    name: 'payment-processor-record-id',
    pattern: /\b(?:acct|ch|cus|in|pi|pm|seti|src|sub|txn)_[A-Za-z0-9]{14,}\b/g,
  },
  {
    name: 'non-test-email',
    pattern: /\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)(?![^\s@]*\.(?:test|invalid|localhost)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    ignore: /^git@github\.com$|@(?:bherila\.net|users\.noreply\.github\.com|sentry\.io)\b|\{|\}|\$|:[a-z]/i,
  },
]

const stagedOnly = process.argv.includes('--staged')
const gitArguments = stagedOnly
  ? ['diff', '--cached', '--name-only', '--diff-filter=ACMR']
  : ['ls-files', '--cached', '--others', '--exclude-standard']
const files = execFileSync('git', [...gitArguments, '-z'], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
  .split('\0')
  .filter(Boolean)
const findings = []

for (const file of files) {
  const extension = path.extname(file).toLowerCase()

  if (
    FORBIDDEN_EXTENSIONS.has(extension)
    || FORBIDDEN_PATHS.some((pattern) => pattern.test(file))
  ) {
    findings.push({ file, line: 0, rule: 'private-data-file' })
    continue
  }

  if (
    SKIP_FILES.has(file)
    || SKIP_EXTENSIONS.has(extension)
    || file.split('/').some((segment) => SKIP_DIRS.has(segment))
  ) {
    continue
  }

  let contents
  try {
    const limit = 2 * 1024 * 1024
    if (stagedOnly) {
      // Read the index even for a partial commit or a missing worktree file.
      const object = ':' + file
      const size = Number(execFileSync('git', ['cat-file', '-s', object], { encoding: 'utf8' }))
      if (size > limit) {
        findings.push({ file, line: 0, rule: 'staged-file-too-large' })
        continue
      }
      contents = execFileSync('git', ['cat-file', 'blob', object], { encoding: 'utf8', maxBuffer: limit })
    } else {
      if (statSync(file).size > limit) {
        continue
      }
      contents = readFileSync(file, 'utf8')
    }
  } catch {
    if (stagedOnly) {
      findings.push({ file, line: 0, rule: 'unreadable-staged-file' })
    }
    continue
  }

  if (contents.includes('\u0000')) {
continue
}

  for (const [index, line] of contents.split('\n').entries()) {
    if (line.includes('sensitive-scan-ignore')) {
continue
}

    for (const rule of RULES) {
      rule.pattern.lastIndex = 0
      let match

      while ((match = rule.pattern.exec(line)) !== null) {
        if (rule.ignore?.test(match[0])) {
continue
}

        findings.push({ file, line: index + 1, rule: rule.name })
      }
    }
  }
}

if (findings.length === 0) {
  console.log(`sensitive-scan: clean (${stagedOnly ? 'staged changes' : 'working tree'})`)
  process.exit(0)
}

console.error(`sensitive-scan: ${findings.length} potential disclosure(s); values are redacted`)

for (const finding of findings) {
  console.error(`${finding.file}:${finding.line} [${finding.rule}]`)
}

process.exit(1)
