const fs = require('node:fs')
const report = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
const summary = ['## Go field guide review', '']
let review = process.argv[3] === 'yes',
  stale = false
for (const { Name, Reviewed, Current, Changes } of report) {
  const impacts = Changes.flatMap((c) => c.Impacts || [])
  const material = Changes.filter((c) => !c.Path.endsWith('.md') || c.Path.startsWith('draft-'))
  summary.push(
    '### ' + Name,
    '',
    Reviewed.slice(0, 12) +
      ' to ' +
      Current.slice(0, 12) +
      ' · ' +
      Changes.length +
      ' changed files · ' +
      impacts.length +
      ' indexed changes',
    '',
  )
  if (material.length) review = true
  if (Name === 'Go port' && Changes.length) stale = true
  for (const change of Changes.slice(0, 30)) {
    const safe = change.Path.replace(/[^a-zA-Z0-9._/-]/g, '?')
    summary.push('- ' + change.Status + ' `' + safe + '` · ' + (change.Impacts?.length || 'manual review'))
  }
  if (Changes.length > 30) summary.push('- See the drift artifact for the full list.')
  summary.push('')
}
summary.push(
  review
    ? 'Run both Astra reviews on affected paths. Inspect the drift artifact before changing pins.'
    : 'Review any documentation changes listed above.',
  '',
  'The automated check does not perform semantic review.',
)
const text = summary.join('\n') + '\n'
console.log(text)
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text)
if (stale) {
  console.error('Go source differs from the reviewed pin. Review the drift and refresh the guide.')
  process.exitCode = 1
}
