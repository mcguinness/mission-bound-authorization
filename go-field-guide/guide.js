const $ = (id) => document.getElementById(id)
const checks = Object.keys(guide.Rules)
const steps = guide.Journey.steps
const tabs = { draft: 'Draft rule', go: 'Go path', test: 'Test evidence', learn: 'Learn Go' }
const node = (tag, text, parent = $('panel')) => {
  const el = document.createElement(tag)
  el.textContent = text
  parent.append(el)
  return el
}
const cases = guide.Cases
const findCase = (id) => cases.find((c) => c.ID === id)
const mapping = (key) => guide.Journey.mappings.find((m) => m.symbol === key)
const last = (c) => (c.Refusal ? 5 : 6)
const list = (items, absent = 'nil') => (items === null ? absent : items.join(', ') || '[]')
const proposal = (c) => list(c.Proposal, 'Omitted (nil)')
const result = (c) => c.Refusal || (c.Missing ? 'Task incomplete' : 'Both targets covered')
const testName = (c) => 'TestRegionalDerivation/' + c.ID
let current, compare, step, tab, symbol, view, query, item, originView, book
function url(changes = {}) {
  const state = { book, current, compare, step, tab, symbol, view, query, item, ...changes }
  const params = new URLSearchParams()
  if (state.view === 'spec') {
    const from = ['flows', 'protocol', 'coverage', 'maintenance'].includes(view)
      ? view + ':' + item
      : originView
    if (from) params.set('from', from)
  }
  if (state.book && ['spec', 'search'].includes(state.view)) params.set('book', state.book)
  if (state.compare) params.set('compare', state.compare.ID)
  if (state.view !== 'journey') params.set('view', state.view)
  if (state.query) params.set('q', state.query)
  if (state.item) params.set('id', state.item)
  return (
    '#regions/' +
    state.current.ID +
    '/' +
    Math.min(state.step, last(state.current)) +
    '/' +
    state.tab +
    (state.symbol ? '/' + state.symbol : '') +
    (params.size ? '?' + params : '')
  )
}
const jump = (changes) => navigate(url(changes))
function link(label, changes, parent = $('panel')) {
  const a = node('a', label, parent)
  a.href = url(changes)
  if (changes.view === 'journey' && changes.tab) a.dataset.inspect = 'true'
  return a
}
const journey = { view: 'journey', query: '', item: '' }
const inspect = (key, n = step) => ({ ...journey, step: n, tab: 'go', symbol: key })
const readRule = (key) => ({ view: 'spec', item: guide.Rules[key].ID, query: '' })
const selectCase = (c) => ({
  ...journey,
  current: c,
  compare: c === compare ? current : compare,
  symbol: '',
})
const mapped = (c) => !c.Proposal?.length
const fields = [
  ['Proposal', proposal],
  ['Trusted ceiling', (c) => list(c.Policy)],
  ['Candidates', (c) => list(c.Candidates)],
  ['Missing', (c) => list(c.Missing, c.Refusal ? 'nil' : 'None')],
  ['Decision', result],
]
function table(parent, headers, rows) {
  const t = node('table', '', parent)
  const head = node('tr', '', node('thead', '', t))
  headers.forEach((h) => (node('th', h, head).scope = 'col'))
  const body = node('tbody', '', t)
  return rows.map((row) => {
    const tr = node('tr', '', body)
    row.forEach((v, i) => {
      const cell = node(i ? 'td' : 'th', v, tr)
      if (!i) cell.scope = 'row'
      else cell.dataset.label = headers[i]
      if (i && ['Missing', 'Candidate'].includes(v)) cell.className = v
    })
    return tr
  })
}
function outcome() {
  const c = current,
    box = $('outcome')
  box.replaceChildren()
  node('h2', 'Expected outcome · ' + c.Name, box)
  const action = (values, name) =>
    values?.find((v) => v.startsWith(name + ' '))?.slice(name.length + 1) || 'None'
  table(
    box,
    ['Region', 'Proposed', 'Policy', 'Result'],
    ['East', 'West'].map((name) => [
      name,
      mapped(c) ? proposal(c) : action(c.Proposal, name),
      action(c.Policy, name),
      c.Refusal ? 'No result' : action(c.Candidates, name) === 'None' ? 'Missing' : 'Candidate',
    ]),
  )
  node('h3', c.Refusal ? 'Refused · ' + c.Refusal : result(c), box)
  node('p', c.Reason, box)
  node(
    'p',
    c.Refusal ? 'Candidates and missing targets are both nil.' : 'Candidates · ' + list(c.Candidates),
    box,
  ).className = 'meta'
  node('strong', 'Neither region is authorized.', box)
  const diff = $('comparison')
  diff.replaceChildren()
  if (!compare) return
  node('h2', 'Case comparison · changed rows highlighted', diff)
  const rows = table(
    diff,
    ['Input or result', c.Name, compare.Name],
    fields.map(([title, get]) => [title, get(c), get(compare)]),
  )
  rows.forEach((tr, i) => {
    const get = fields[i][1]
    if (get(c) !== get(compare)) {
      tr.className = 'highlight'
      node('small', 'Changed', tr.cells[0])
    }
  })
  link('Swap cases', { current: compare, compare: c, symbol: '' }, diff)
  link('Close comparison', { compare: null }, diff)
}
function scenario(c) {
  const refusal = !!c.Refusal
  const mappingMode = mapped(c)
  const checks = refusal
    ? 'No candidate reaches checkCandidate. The test asserts the refusal and both nil slices.'
    : mappingMode
      ? 'Each eligible policy entry serves as both operands. The checks do not establish containment against a caller proposal.'
      : 'checkCandidate validates the result and checks the proposal (p) and trusted ceiling (c) separately. Either failure rejects it.'
  const details = [
    'Both targets remain in the Intent. The host admits inspect on either resource. The caller wraps the Intent and passes the proposal separately. Proposal · ' +
      proposal(c) +
      '.',
    (c.Proposal === null
      ? 'Submit parses the Intent and skips proposal validation because the proposal is nil.'
      : 'Submit parses the Intent and validates the supplied proposal, including an explicit empty array.') +
      ' The issuer stores the request in memory only after successful intake. The interaction ID grants no authority.',
    'The host must authorize disclosure separately. Submission returns detached original Intent bytes and preserves the proposal as submitted · ' +
      proposal(c) +
      '. This simulation continues through a private test helper. The separate public preview requires an explicit nonempty proposal.',
    testName(c) +
      ' submits and reads the request, then independently supplies the ceiling · ' +
      list(c.Policy) +
      '. The test helper groups entries by target. Submit never calls it.',
    c.Reason + ' ' + checks,
    c.Reason +
      ' The test checks the returned lists and rereads the unchanged inputs. No approval, token issuance or downstream enforcement occurs.',
  ]
  return steps.map((base, i) => {
    const s = { ...base, detail: details[i] }
    if (i === 1) s.path = s.path.filter(reached)
    if (i === 4 && refusal) {
      s.title = 'Derivation refuses the request'
      s.path = ['pairHost.deriveWithPolicy', 'deriveRegionalCandidates', 'TestRegionalDerivation']
      if (c.Policy.length) s.path.push('pairHost.derivePair', 'resourcePairRules.intersect')
      s.example = 'deriveRegionalCandidates'
      s.learn =
        'The helper returns nil, nil, err on total refusal. The test distinguishes nil slices from allocated empty slices, even though len returns zero for both.'
    }
    if (i === 4 && mappingMode && !refusal) s.title = 'Kernel checks the mapped candidate'
    if (i === 4 && (mappingMode || refusal)) s.rule = checks
    if (i === 5) {
      s.rule = c.Missing
        ? 'The missing list records ' +
          list(c.Missing) +
          ' in this example. The draft does not prescribe that report.'
        : 'Complete task coverage does not establish approval or permission to act.'
      if (mappingMode)
        s.learn =
          'regionalBound checks the expected candidate and policy. With no submitted entries, len(bounds) is zero and the proposal comparison is skipped.'
    }
    return s
  })
}
for (const c of cases) {
  for (const id of ['case', 'compare']) node('option', c.Name, $(id)).value = c.ID
}
$('case').onchange = () => jump(selectCase(findCase($('case').value)))
$('compare').onchange = () => jump({ compare: findCase($('compare').value) })
const stepLinks = steps.map((s, i) => {
  if (i === 3) node('div', 'Simulation continues in test code', $('steps')).className = 'boundary'
  const a = node('a', '', $('steps'))
  node('span', i + 1, a)
  node('b', '', a)
  node('small', '', a)
  return a
})
const tabButtons = Object.keys(tabs).map((key) => {
  const b = node('button', tabs[key], $('tabs'))
  b.id = key
  b.setAttribute('role', 'tab')
  b.setAttribute('aria-controls', 'panel')
  b.onclick = () => jump({ tab: key })
  return b
})
$('tabs').onkeydown = (event) => {
  const i = tabButtons.indexOf(event.target)
  const next = { ArrowRight: (i + 1) % 4, ArrowLeft: (i + 3) % 4, Home: 0, End: 3 }[event.key]
  if (next === undefined) return
  event.preventDefault()
  tabButtons[next].focus()
  tabButtons[next].click()
}
$('prev').onclick = () => jump({ step: step - 1, symbol: '' })
$('next').onclick = () => jump({ step: step + 1, symbol: '' })

const sections = new Map(guide.Sections.map((s) => [s.ID, s]))
const draftName = (s) =>
  s.Draft === 'oauth'
    ? 'OAuth binding'
    : s.Draft === 'resource'
      ? 'Resource Access'
      : guide.Books[s.Spec].Title
const sectionTitle = (s) => draftName(s) + ' / ' + s.Title
const ruleSection = (r) =>
  sections.get((r.Spec.includes('resource-access') ? 'resource/' : 'oauth/') + r.Reading)
const sectionURL = (s) => ({ view: 'spec', item: s.ID, query: '' })
const admission = [
  'SubmissionAdmission.Validate',
  'submissionAdmission.validate',
  'submissionAdmission.validateEntry',
  'checkSubmissionTarget',
]
const validation = admission[2]
const normalize = (text) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
function matches(text) {
  return normalize(query) ? normalize(text).includes(normalize(query)) : text.includes(query)
}
function marked(parent, text) {
  if (!normalize(query)) {
    parent.append(text)
    return
  }
  const pattern = new RegExp(normalize(query).split(' ').join('[^a-z0-9]+'), 'ig')
  let start = 0
  for (const m of text.matchAll(pattern)) {
    parent.append(text.slice(start, m.index))
    node('mark', m[0], parent)
    start = m.index + m[0].length
  }
  parent.append(text.slice(start))
}
// Local draft references resolve in their own document. Preserve external
// citations as text instead of guessing that a similar heading is the target.
function prose(parent, s, text) {
  const body = node('div', '', parent)
  body.className = 'prose'
  for (const para of text.split(/\n\n+/)) {
    const p = node('p', '', body)
    let offset = 0
    for (const m of para.matchAll(/\{\{([^{}]+)\}\}|\*\*([^*]+)\*\*|`([^`]+)`|\*([A-Za-z][^*\n]*?)\*/g)) {
      marked(p, para.slice(offset, m.index))
      const ref = sections.get(s.Draft + '/' + m[1])
      if (ref) {
        const a = link('', sectionURL(ref), p)
        a.title = ref.Title
        marked(a, m[1])
      } else
        marked(
          node(m[2] ? 'strong' : m[3] ? 'code' : m[4] ? 'em' : 'span', '', p),
          m[1] || m[2] || m[3] || m[4],
        )
      offset = m.index + m[0].length
    }
    marked(p, para.slice(offset))
  }
}
function sectionBody(parent, s) {
  flowLinks(s.ID, parent)
  prose(parent, s, s.Body)
  node(
    'p',
    s.Spec + ':' + s.Line + ' · #' + s.ID.split('/')[1] + ' · Spec pin ' + s.Revision,
    parent,
  ).className = 'meta'
  const idx = guide.Sections.indexOf(s)
  for (const i of [idx - 1, idx + 1]) {
    const other = guide.Sections[i]
    if (other?.Draft === s.Draft)
      link((i < idx ? '← Previous · ' : 'Next · ') + other.Title, sectionURL(other), parent)
  }
}
function flowEvidence(key) {
  if (view !== 'spec' || !originView?.startsWith('flows:')) return
  const [fid, sid] = originView.slice(6).split('/')
  const f = guide.Flows.find((f) => f.ID === fid)
  const d = f?.Steps.find((d) => d.ID === sid) || f?.Steps[0]
  if (d?.Symbol === key) return { id: fid + '/' + d.ID, d }
}
function applicability(key) {
  if (flowEvidence(key)) return mapping(key).rationale
  if (key === validation) {
    if (!current.Proposal?.length)
      return (
        'Reference only. ' +
        (current.Proposal === null
          ? 'Omission skips proposal validation.'
          : 'The empty array is checked, but contains no entry to validate.')
      )
    return mapping(key).rationale
  }
  if (current.Refusal) return 'Reference only. This refusal produces no candidate to check.'
  if (mapped(current) && key === 'pairHost.checkCandidate')
    return 'Reference only. The helper maps from trusted policy. Its treatment of [] is local to this example.'
  return mapping(key).rationale
}
function clause(parent, key, expanded) {
  const r = guide.Rules[key],
    m = mapping(key),
    s = ruleSection(r)
  node('h3', m.title, parent)
  node('p', m.scope, parent).className = 'label'
  node('p', applicability(key), parent)
  prose(node('blockquote', '', parent), s, r.Text)
  node('code', r.ID, parent)
  requirementMeta(
    guide.Requirements.find((row) => row.ID === r.ID),
    parent,
  )
  node(
    'p',
    r.Role +
      ' · ' +
      r.Strength +
      ' · ' +
      r.Applicability.Kind +
      ' · Manifest #' +
      r.Anchor +
      ' · Reading #' +
      r.Reading,
    parent,
  ).className = 'meta'
  const evidence = flowEvidence(key)
  if (evidence) {
    link('Inspect ' + key + ' →', flowURL(evidence.id + '/go'), parent)
    link(evidence.d.Test, flowURL(evidence.id + '/test'), parent)
  } else {
    node('p', 'Regional case · ' + current.Name, parent).className = 'meta'
    link('Inspect ' + key + ' →', inspect(key, m.step), parent)
    link(
      m.test === 'TestRegionalDerivation' ? testName(current) : m.test,
      { ...journey, step: m.step, tab: 'test', symbol: key },
      parent,
    )
  }
  if (!expanded) link('Open specification', readRule(key), parent)
  const context = node('details', '', parent)
  node('summary', 'Read in context · full section', context)
  sectionBody(context, s)
  context.open = expanded
}
function draft(s) {
  const panel = $('panel')
  if (symbol && !mapping(symbol)) {
    node('p', 'No draft requirement mapped to ' + symbol + '.')
    if (admission.includes(symbol))
      link('Related admission check · validateEntry', { tab: 'draft', symbol: validation, step: 2 })
    link('Browse mapped rules', { view: 'spec' })
    return
  }
  if (symbol || step === 5) {
    const key = symbol || 'pairHost.checkCandidate'
    clause(panel, key, false)
    for (const other of checks)
      if (other !== key && mapping(other).step === mapping(key).step)
        link('Related rule · ' + mapping(other).title, { symbol: other })
    return
  }
  const reading = sections.get(s.reading)
  node('h3', sectionTitle(reading))
  node('p', s.rule)
  node('p', 'Reading context · No direct requirement mapping for this passage.').className = 'meta'
  prose(panel, reading, reading.Body.split('\n\n')[0])
  link('Read full section →', sectionURL(reading))
  if (step === 2) link('Mapped validation check · Submission Processing Order', { symbol: validation })
  if (step === 1) link('Submission envelope', sectionURL(sections.get('oauth/submission-envelope')))
  if (step === 3) link('Readback implementation', inspect('Submissions.Submission'))
  if (step === 4) link('Test helper', inspect('DeriveRegions'))
  if (step === 6) link('Test assertions', inspect('TestRegionalDerivation'))
}
function reached(key) {
  if (guide.Links[key] && !guide.StepsBySource[key]) return false
  if (['Open', 'TestRegionalSubmission', 'TestSubmissionPayment', 'checkSubmission'].includes(key))
    return false
  if (
    admission.includes(key) &&
    (current.Proposal === null || (!current.Proposal.length && admission.indexOf(key) >= 2))
  )
    return false
  if (!current.Policy.length && ['pairHost.derivePair', 'resourcePairRules.intersect'].includes(key))
    return false
  return !(
    current.Refusal &&
    ['pairHost.checkCandidate', 'resourcePairRules.contains', 'regionalBound'].includes(key)
  )
}
function source(s) {
  const key = symbol || s.path[0],
    src = guide.Sources[key]
  const path = node('div', '')
  path.className = 'path'
  for (const name of s.path) {
    const a = link(name, inspect(name), path)
    if (key === name) a.setAttribute('aria-current', 'true')
  }
  node('h4', key + ' · ' + src.Kind)
  if (src.Package)
    node(
      'p',
      'Package ' +
        src.Package +
        (src.Receiver ? ' · Receiver ' + src.Receiver : '') +
        (key === 'Open' ? ' · Separate SQLite module' : ''),
    ).className = 'meta'
  if (!reached(key)) node('p', 'Reference only · Outside the selected case path.').className = 'notice'
  if (mapping(key)) link('Read mapped draft rule →', { tab: 'draft', symbol: key })
  else node('p', 'No direct draft mapping for this symbol.').className = 'meta'
  const labels = {
    direct: ['Calls → ', 'Called by · '],
    interface: ['Interface dispatch · ', 'Dispatched by · '],
    harness: ['Test harness · ', 'Used by test · '],
    fixture: ['Reads fixture · ', 'Read by · '],
  }
  for (const [direction, edges] of [guide.Outgoing[key], guide.Incoming[key]].entries()) {
    for (const edge of edges || []) {
      const target = direction ? edge.from : edge.to
      const targets = guide.StepsBySource[target] || []
      const n = targets.includes(step) ? step : targets[0] || step
      link(
        labels[edge.kind][direction] + target + (reached(target) ? '' : ' (reference)'),
        inspect(target, n),
      ).className = edge.kind
    }
  }
  flowLinks(key, $('panel'))
  renderCode(src, $('panel'), current.Name)
}
function renderCode(src, parent, caseName) {
  const row = node('div', '', parent)
  row.className = 'location'
  const loc = node('code', src.Path + ':' + src.Line, row)
  node('small', 'Lines ' + src.Line + '–' + src.End, row)
  const copy = node('button', 'Copy location', row)
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(loc.textContent)
      copy.textContent = 'Copied'
    } catch {
      const range = document.createRange()
      range.selectNodeContents(loc)
      getSelection().removeAllRanges()
      getSelection().addRange(range)
      copy.textContent = 'Selected for copy'
    }
  }
  const pre = node('pre', '', parent)
  pre.tabIndex = 0
  src.Code.trimEnd()
    .split('\n')
    .forEach((line, i) => {
      const span = node('span', line + '\n', pre)
      span.dataset.line = src.Line + i
      if (
        line.includes('h.rules.contains(') ||
        line.includes('slices.Contains(targets, target)') ||
        line.includes('selected.schema.Validate(') ||
        line.includes('selected.policy.Decide(') ||
        line.includes('a.Resource != b.Resource') ||
        (caseName && line.includes('{"' + caseName + '",'))
      )
        span.className = 'highlight'
    })
}
function evidence() {
  const c = current
  if (symbol) {
    node('h4', symbol + ' · Test evidence')
    if (symbol === 'Open') {
      node(
        'p',
        'No SQLite test is mapped to this regional step. The regional test never opens this adapter.',
      ).className = 'notice'
      link('Return to Open', inspect(symbol))
      return
    }
    if (
      [
        'TestSubmissionPayment',
        'checkSubmission',
        validation,
        'checkSubmissionTarget',
        'submissionAdmission.validate',
      ].includes(symbol)
    ) {
      node(
        'p',
        'Separate payment fixture · TestSubmissionPayment checks unknown types, invalid schemas and targets outside the Intent. It does not exercise the public submission wrapper or OAuth transport.',
      )
      observed($('panel'), 'TestSubmissionPayment')
      link('Read TestSubmissionPayment', inspect('TestSubmissionPayment', 2))
      node(
        'pre',
        "GOWORK=off GOEXPERIMENT=jsonv2 go test -mod=readonly -count=1 -v ./kernel -run '^TestSubmissionPayment$'",
      ).tabIndex = 0
    }
    if (symbol === 'TestRegionalSubmission') {
      observed($('panel'), symbol)
      node(
        'p',
        'Separate issuer test · The caller previews both entries under different ceilings. Omission and [] refuse preview. Readback preserves all three inputs.',
      )
      node(
        'pre',
        "GOWORK=off GOEXPERIMENT=jsonv2 go test -mod=readonly -count=1 -v ./issuer -run '^TestRegionalSubmission$'",
      ).tabIndex = 0
    }
    if (!reached(symbol)) {
      node(
        'p',
        'Outside this regional case. No evidence for this symbol from ' + testName(c) + '.',
      ).className = 'notice'
      link('View case evidence separately', { symbol: '' })
      return
    }
    node(
      'p',
      'Regional case context · Expected behavior only. The test does not record individual calls.',
    ).className = 'meta'
  }
  node('h4', testName(c))
  node(
    'p',
    'Expected · ' + (step <= 3 ? 'Successful readback with proposal ' + proposal(c) + '. ' : '') + c.Reason,
  )
  node(
    'p',
    'Candidates · ' +
      list(c.Candidates) +
      ' / Missing · ' +
      list(c.Missing, c.Refusal ? 'nil' : 'None') +
      ' / Error · ' +
      (c.Refusal || 'nil'),
  )
  link('Read TestRegionalDerivation', inspect('TestRegionalDerivation'))
  if (!c.Refusal) link('Inspect regionalBound', inspect('regionalBound'))
  if (step <= 3) link('Separate intake test · both entries, nil and []', inspect('TestRegionalSubmission'))
  observed($('panel'), testName(c))
  node(
    'pre',
    "GOWORK=off GOEXPERIMENT=jsonv2 go test -mod=readonly -count=1 -v ./kernel -run '^TestRegionalDerivation$/^" +
      c.ID +
      "$'",
  ).tabIndex = 0
  const pins = node('details', '')
  node('summary', 'Source revisions', pins)
  node('p', 'Go ' + guide.Go + ' · Draft snapshot ' + guide.Draft, pins)
  node(
    'p',
    'Independent TypeScript references · Frozen ' +
      guide.FrozenTS +
      ' · Reviewed ' +
      guide.ReviewedTS +
      '. No TypeScript result is imported.',
    pins,
  )
  node(
    'p',
    'Integration gap · No authenticated disclosure, approval, token issuance or enforcement is demonstrated.',
  )
}
const lessons = {
  Open: 'Open is exported by the separate SQLite module. The regional issuer keeps pending requests in memory, so this adapter is outside the journey.',
  'resourcePairRules.contains':
    'The receiver r supplies concrete Resource Access rules. The two return values distinguish failed containment from an evaluation error.',
  'SubmissionAdmission.Validate':
    'The lowercase submissionAdmission is a type alias for SubmissionAdmission. The exported Validate wrapper calls the unexported validate method on the same receiver.',
  'submissionAdmission.validate':
    'A nil proposal skips this method. A present empty array decodes to a non-nil slice, so the loop runs zero times.',
  'submissionAdmission.validateEntry':
    'The map lookup returns both a model and a presence flag. An unsupported type fails before the schema and policy run.',
  checkSubmissionTarget:
    'slices.Contains compares strings for exact equality. No URI normalization changes the requested target.',
}
function showJourney() {
  $('case').value = current.ID
  $('compare').value = compare?.ID || ''
  for (const option of $('compare').options) option.disabled = option.value === current.ID
  $('browse').href = url({ view: 'cases' })
  outcome()
  const path = scenario(current),
    s = path[step - 1]
  stepLinks.forEach((a, i) => {
    const skipped = i >= last(current)
    if (skipped) a.removeAttribute('href')
    else a.href = url({ step: i + 1, symbol: '' })
    a.setAttribute('aria-disabled', skipped)
    a.setAttribute('aria-current', step === i + 1 ? 'step' : 'false')
    a.children[1].textContent = path[i].title
    a.children[2].textContent = skipped ? 'Skipped' : path[i].lane
  })
  $('prev').disabled = step === 1
  $('next').disabled = step === last(current)
  $('counter').textContent = 'Step ' + step + ' of 6 · ' + s.lane
  $('title').textContent = s.title
  $('detail').textContent = s.detail
  tabButtons.forEach((b) => {
    b.setAttribute('aria-selected', b.id === tab)
    b.tabIndex = b.id === tab ? 0 : -1
  })
  const panel = $('panel')
  panel.replaceChildren()
  panel.setAttribute('aria-labelledby', tab)
  if (tab === 'draft') draft(s)
  else if (tab === 'go') source(s)
  else if (tab === 'test') evidence()
  else {
    if (symbol) {
      node('h4', symbol + ' · Learn Go')
      if (symbol !== s.example) {
        node('p', lessons[symbol] || 'No separate lesson is indexed for this declaration.')
        link('Return to ' + symbol, inspect(symbol))
        link('Open step ' + step + ' lesson separately', { symbol: '' })
        return
      }
    }
    node('p', s.learn)
    link('Read the example →', inspect(s.example))
  }
}
const reader = $('reader')
function allCases() {
  node('h1', 'Regional cases', reader)
  node(
    'p',
    'The Intent always asks for east and west. Arrays preserve test order. Select a case to follow its path.',
    reader,
  )
  const rows = table(
    reader,
    ['Case', ...fields.map(([name]) => name)],
    cases.map((c) => ['', ...fields.map(([, get]) => get(c))]),
  )
  rows.forEach((tr, i) => link(cases[i].Name, selectCase(cases[i]), tr.cells[0]))
}
const views = {
  protocol: 'Protocol',
  journey: 'Journeys',
  flows: 'Flows',
  coverage: 'Coverage',
  architecture: 'Architecture',
  spec: 'Specification',
  search: 'Search',
  runs: 'Runs',
  maintenance: 'Maintenance',
}
function render() {
  const [route, params] = location.hash.split('?')
  const m = /^#regions\/([a-z_]+)\/([1-6])\/(draft|go|test|learn)(?:\/([\w.]+))?$/.exec(route)
  const p = new URLSearchParams(params)
  current = findCase(m?.[1]) || cases[0]
  compare = findCase(p.get('compare'))
  step = Math.min(Number(m?.[2] || 5), last(current))
  tab = m?.[3] || 'draft'
  symbol = m?.[4] || ''
  view = p.get('view') || 'journey'
  query = p.get('q') || ''
  book = p.get('book') || ''
  item = p.get('id') || ''
  originView = p.get('from') || ''
  if (
    location.hash &&
    (!m ||
      !findCase(m[1]) ||
      (symbol && !Object.hasOwn(guide.Sources, symbol)) ||
      (p.has('compare') && (!compare || compare === current)) ||
      (!Object.hasOwn(views, view) && view !== 'cases'))
  )
    view = 'invalid'
  if (view !== 'invalid' && location.hash !== url()) history.replaceState(null, '', url())
  $('views').replaceChildren()
  for (const [key, label] of Object.entries(views)) {
    const a = link(label, { view: key, query: '', item: '' }, $('views'))
    if (key === view) a.setAttribute('aria-current', 'page')
  }
  $('journey').hidden = view !== 'journey'
  reader.hidden = view === 'journey'
  reader.replaceChildren()
  if (view === 'journey') {
    showJourney()
    return
  }
  if (view === 'invalid') {
    node('h1', 'Unknown guide selection', reader)
    node('a', 'Return to east', reader).href = '#regions/east/5/draft'
    return
  }
  if (view === 'maintenance') return showMaintenance()
  if (view === 'runs') return showRuns()
  if (view === 'flows') return showFlows()
  if (view === 'protocol') return showProtocol()
  if (view === 'coverage') return showCoverage()
  if (view === 'architecture' && item) return showFile()
  if (view === 'spec' && originView) {
    const [where, id] = originView.split(':')
    link('← Return to ' + views[where], { view: where, item: id, query: '' }, reader)
  } else link('← Journey · ' + current.Name + ' · Step ' + step, journey, reader)
  if (view === 'cases') allCases()
  else if (view === 'architecture') architecture()
  else search()
}

function architecture() {
  node('h1', 'Architecture', reader)
  link('Browse all Go files · ' + guide.Files.length, { item: 'files' }, reader)
  link('Explore all flows', flowURL(''), reader)
  node(
    'p',
    'Selected case · ' +
      current.Name +
      '. The arrows below describe reviewed calls. The package list groups responsibilities and does not imply a call between packages.',
    reader,
  )
  const flow = node('article', '', reader)
  node('h2', 'Public submission · caller and issuer', flow)
  for (const [text, keys] of [
    ['Configure', ['NewWithSubmissions', 'CompileSubmission']],
    [
      'Submit',
      ['Issuer.Submit', 'Submissions.Submit', 'Submissions.admitPending', 'ParseMissionIntent', 'parseMissionIntent', 'ParseStrict'],
    ],
    ['Proposal validation', ['Submissions.admitPending', ...admission].filter(reached)],
    ['Separate readback', ['Issuer.Submission', 'Submissions.Submission', 'Submissions.lookupPending']],
  ]) {
    const row = node('div', '', flow)
    if (text === 'Proposal validation' && current.Proposal === null) {
      node('p', 'Proposal validation · Skipped because the proposal is omitted.', row)
      continue
    }
    node('b', text + ' ', row)
    keys.forEach((key, i) => {
      if (i) node('span', '→ ', row)
      link(key, inspect(key, guide.StepsBySource[key]?.[0] || 2), row)
    })
    if (text === 'Proposal validation' && current.Proposal.length === 0)
      node('p', 'The array is empty. Per-entry checks are skipped.', row)
  }
  node(
    'p',
    'Pending data stays in issuer memory. The host controls disclosure. The interaction ID carries no permission.',
    flow,
  )
  node('div', 'Simulation continues in test code', flow).className = 'boundary'
  link('Compare the public preview and its refusals', flowURL('submission/preview'), flow)
  node('h2', 'Test orchestration and private kernel', flow)
  const path = [
    'TestRegionalDerivation',
    'DeriveRegions',
    'deriveRegionalCandidates',
    'pairHost.deriveWithPolicy',
    'pairHost.derivePair',
    'pairHost.checkCandidate',
  ]
  for (const [i, key] of path.entries()) {
    if (!reached(key)) break
    if (i) node('span', i <= 3 ? '⇢ ' : '→ ', flow)
    link(key, inspect(key, i <= 2 ? 4 : 5), flow)
  }
  node(
    'p',
    '→ Direct call · ⇢ Test orchestration. Interface dispatch is labeled separately in Go path.',
    flow,
  ).className = 'meta'
  node('p', current.Reason, flow)
  if (current.Refusal)
    node('p', current.Refusal + ' · Both result slices are nil.', flow).className = 'notice'
  const groups = [
    [
      'Caller and test harness',
      'Test files only. The caller supplies the ceiling separately in the derivation test.',
      (s) => s.Kind === 'Test only' || s.Kind === 'Fixture',
    ],
    [
      'core',
      'JSON representations, strict parsing and commitments.',
      (s) => s.Path.startsWith('go-impl/core/'),
    ],
    [
      'issuer',
      'Submission, readback, candidate preview and lifecycle.',
      (s) => s.Path.startsWith('go-impl/issuer/') && !s.Path.includes('/sqlite/'),
    ],
    [
      'kernel',
      'Intent validation, admission, explicit previews and private policy mapping.',
      (s) => s.Path.startsWith('go-impl/kernel/'),
    ],
    [
      'issuer/sqlite · separate module',
      'Optional snapshot persistence. The regional example never opens this adapter.',
      (s) => s.Path.includes('/sqlite/'),
    ],
  ]
  const grid = node('div', '', reader)
  grid.className = 'packages'
  for (const [i, [name, description, match]] of groups.entries()) {
    const article = node('article', '', grid)
    node('h3', name, article)
    node('p', description, article)
    for (const [key, src] of Object.entries(guide.Sources)) {
      if (!match(src) || (i && src.Kind === 'Test only') || (!guide.StepsBySource[key] && guide.Links[key]))
        continue
      const a = link(key, inspect(key, guide.StepsBySource[key]?.[0] || step), article)
      a.title = src.Kind
      if (!reached(key)) a.append(' (reference)')
    }
  }
  node('h3', 'Outside the demonstrated path', reader)
  node(
    'p',
    'Client shaping, authenticated approval, durable pending state, token issuance and downstream enforcement require separate integration evidence.',
    reader,
  )
}
function search() {
  const spec = view === 'spec'
  node('h1', spec ? 'Specification' : 'Search the guide', reader)
  node(
    'p',
    spec
      ? 'Search all 41 pinned specifications and 3,088 requirements. Three requirements have partial Go mappings.'
      : 'Search selected Go declarations, regional cases and all pinned drafts.',
    reader,
  )
  const form = node('form', '', reader)
  form.className = 'controls'
  const filter = node('select', '', form)
  filter.setAttribute('aria-label', 'Draft')
  node('option', 'All specifications', filter).value = ''
  for (const b of Object.values(guide.Books)) node('option', b.Title, filter).value = b.ID
  filter.value = book
  const allowed = (r) => !book || guide.Books[r.Spec].ID === book
  filter.onchange = () => jump({ book: filter.value, item: '', query: input.value.trim() })
  const input = node('input', '', form)
  input.type = 'search'
  input.setAttribute('aria-label', 'Search')
  input.placeholder = spec ? 'proposal_hash' : 'checkCandidate'
  input.value = query
  node('button', 'Search', form)
  form.onsubmit = (e) => {
    e.preventDefault()
    jump({ query: input.value.trim(), item: '' })
  }
  if (item) {
    link('← Results', { item: '' }, reader)
    if (Object.hasOwn(guide.ByRequirement, item)) {
      clause(node('article', '', reader), guide.ByRequirement[item], true)
    } else if (guide.Requirements.some((r) => r.ID === item)) {
      requirementDetail(guide.Requirements.find((r) => r.ID === item))
    } else if (sections.has(item)) {
      const s = sections.get(item)
      const article = node('article', '', reader)
      node('h3', sectionTitle(s), article)
      node('p', 'Draft reading · No Go mapping is implied by a text match.', article).className = 'meta'
      requirementsList(
        guide.Requirements.filter((r) => r.Section === s.ID),
        article,
        'Requirements at this anchor',
      )
      sectionBody(article, s)
      for (const [key, r] of Object.entries(guide.Rules)) {
        if (ruleSection(r) === s) link('Separate mapped requirement · ' + r.ID, readRule(key), article)
      }
      if (item === 'oauth/proposal-validation')
        link('Related requirement · Submission Processing Order', readRule(validation), article)
    } else node('p', 'No mapping or reading section found.', reader)
    return
  }
  let count = 0
  for (const [key, r] of Object.entries(guide.Rules)) {
    const m = mapping(key)
    if (!allowed(r) || (query && ![r.ID, r.Text, key, m.title].some(matches))) continue
    count++
    const article = node('article', '', reader)
    node('h2', 'Mapped requirement · ' + m.scope, article)
    link(m.title, { item: r.ID }, article)
    marked(node('p', '', article), r.ID)
    if (query && matches(r.Text)) marked(node('blockquote', '', article), r.Text)
    node('p', applicability(key), article)
    link('Inspect ' + key, inspect(key, m.step), article)
  }
  if (!count)
    node(
      'p',
      'No mapped requirement matches this search. Draft text and Go source matches are listed separately.',
      reader,
    ).className = 'notice'
  const reqs = guide.Requirements.filter(
    (r) =>
      allowed(r) &&
      (!query ||
        [r.ID, r.Text, r.Role, r.Strength, JSON.stringify(r.Applicability), ...(r.Profiles || [])].some(
          matches,
        )),
  )
  requirementsList(reqs, reader, 'Manifest requirements')
  count += reqs.length
  const reading = guide.Sections.filter(
    (s) => allowed(s) && (!query || [s.Title, s.ID, s.Body, s.Spec, draftName(s)].some(matches)),
  )
  if (reading.length) {
    node('h3', 'Draft reading · ' + reading.length + ' sections', reader)
    node(
      'p',
      'These are text matches and cross-references. Only the mapped requirements above link directly to Go checks.',
      reader,
    ).className = 'meta'
    for (const draft of new Set(['oauth', 'resource', ...reading.map((s) => s.Draft)])) {
      const results = reading.filter((s) => s.Draft === draft)
      if (!results.length) continue
      const group = node('details', '', reader)
      group.open = !!query && (reading.length < 100 || results.some((s) => matches(s.Title)))
      node('summary', draftName(results[0]) + ' · ' + results.length, group)
      if (query)
        results.sort(
          (a, b) =>
            Number(normalize(b.Title) === normalize(query)) -
              Number(normalize(a.Title) === normalize(query)) ||
            Number(matches(b.Title)) - Number(matches(a.Title)),
        )
      for (const s of results) {
        count++
        const row = node('div', '', group)
        row.className = 'reading'
        marked(link('', { item: s.ID }, row), s.Title)
        node('small', '#' + s.ID.split('/')[1], row)
        if (query) {
          const para = s.Body.split(/\n\n+/).find(matches)
          if (para) {
            const words = normalize(query).split(' ')
            const pos = normalize(query)
              ? para.search(new RegExp(words.join('[^a-z0-9]+'), 'i'))
              : para.indexOf(query)
            const start = Math.max(pos - 65, 0),
              end = pos + query.length + 100
            marked(
              node('p', '', row),
              (start ? '…' : '') + para.slice(start, end) + (end < para.length ? '…' : ''),
            )
          }
        }
      }
    }
  }
  if (!spec) {
    node('h3', 'Go source and cases', reader)
    for (const [key, s] of Object.entries(guide.Sources)) {
      if (![key, s.Path, s.Kind, s.Code].some(matches)) continue
      count++
      const row = node('div', '', reader)
      link(key, declarationURL(key), row)
      node('small', s.Kind + ' · ' + s.Path + ':' + s.Line, row)
    }
    if (query) {
      for (const f of guide.Files) {
        const names = Object.keys(f.Names).filter(matches)
        if (!names.length && !matches(f.Path)) continue
        count++
        link(
          f.Path + (names.length ? ' · ' + names.slice(0, 3).join(', ') : ''),
          { view: 'architecture', item: f.Path, query: '' },
          reader,
        )
      }
    }
    for (const c of cases)
      if ([c.Name, c.Reason, c.Refusal, testName(c)].some(matches)) {
        count++
        link('Case · ' + c.Name, selectCase(c), reader)
      }
  }
  if (!count) node('p', 'No match in the indexed drafts or selected declarations.', reader)
}
// Save positions per history entry. Rebuild the destination before restoring
// the scroll offset, even when the intervening view was much shorter.
history.scrollRestoration = 'manual'
function navigate(hash, origin = document.activeElement) {
  const before = view
  const wasStep = origin?.closest('#steps')
  const wasPanel = origin?.closest('#panel')
  history.replaceState({ y: scrollY }, '', location.href)
  if (hash !== location.hash) history.pushState(null, '', hash)
  render()
  if (view !== 'journey') {
    reader.tabIndex = -1
    reader.focus({ preventScroll: true })
    scrollTo(0, 0)
  } else if (wasPanel || (before !== 'journey' && origin?.dataset.inspect)) {
    $('panel').focus({ preventScroll: true })
    $('tabs').scrollIntoView()
  } else if (before !== 'journey' || (wasStep && matchMedia('(max-width:850px)').matches)) {
    if (wasStep) {
      $('title').focus({ preventScroll: true })
      document.querySelector('.inspector').scrollIntoView()
    } else scrollTo(0, 0)
  }
}
document.addEventListener('click', (event) => {
  const a = event.target.closest('a[href^="#"]')
  if (
    !a ||
    event.defaultPrevented ||
    event.button ||
    event.ctrlKey ||
    event.metaKey ||
    event.shiftKey ||
    event.altKey
  )
    return
  event.preventDefault()
  navigate(a.hash, a)
})
window.onpopstate = (event) => {
  render()
  scrollTo(0, event.state?.y || 0)
}
const initial = location.hash
render()
if (initial && view === 'journey' && symbol) $('tabs').scrollIntoView()
