const assert = require('node:assert/strict')
const { spawnSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guide-review-'))
try {
  const file = path.join(dir, 'sample.json')
  const check = (name, paths, review = 'no') => {
    const Changes = paths.map((Path) => ({ Path, Status: 'M' }))
    fs.writeFileSync(file, JSON.stringify([{ Name: name, Reviewed: 'abc', Current: 'def', Changes }]))
    return spawnSync(process.execPath, ['review-summary.cjs', file, review], {
      encoding: 'utf8',
      env: { ...process.env, GITHUB_STEP_SUMMARY: '' },
    })
  }
  const go = check('Go port', ['go-impl/kernel/intent.go'])
  assert.equal(go.status, 1)
  assert.match(go.stderr, /reviewed pin/)
  assert.equal(check('Go port', ['go-impl/COVERAGE_PLAN.md']).status, 1)
  for (const [name, files] of [
    ['TypeScript reference', ['src/issuer.ts']],
    ['Drafts', ['draft-example.md']],
    ['Go port', [], 'yes'],
  ]) {
    const result = check(name, files, files.length ? 'no' : 'yes')
    assert.equal(result.status, 0)
    assert.match(result.stdout, /both Astra/)
  }
  assert.doesNotMatch(check('TypeScript reference', ['src/PLAN.md']).stdout, /both Astra/)
} finally {
  fs.rmSync(dir, { recursive: true, force: true })
}
