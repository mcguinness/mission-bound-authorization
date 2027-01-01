// The regional case simulator retains its existing deep links. Other journeys
// are generated from the same declaration, test and reading indexes.
function flowURL(id) {
  return { view: 'flows', item: id, query: '' }
}
function declarationURL(key) {
  const id = guide.Links[key]?.[0]
  if (!guide.StepsBySource[key] && id)
    return flowURL(id + '/' + (guide.Sources[key].Kind === 'Test only' ? 'test' : 'go'))
  return inspect(key, guide.StepsBySource[key]?.[0] || step)
}
function flowLinks(key, parent) {
  for (const id of guide.Links[key] || []) {
    const [fid, sid] = id.split('/')
    const f = guide.Flows.find((f) => f.ID === fid)
    link('Flow · ' + f.Title + ' / ' + f.Steps.find((d) => d.ID === sid).Title, flowURL(id), parent)
  }
}
function flowCard(parent, title, question, destination) {
  const a = link('', destination, parent)
  a.className = 'flow-card'
  node('h3', title, a)
  node('p', question, a)
  node('span', 'Explore →', a)
}
function showFlows() {
  if (!item) {
    node('h1', 'Explore the Go port', reader)
    node(
      'p',
      'Choose a question. Each path separates the implementation, the test that exercises it and the remaining integration work.',
      reader,
    )
    const grid = node('div', '', reader)
    grid.className = 'packages'
    flowCard(
      grid,
      'Regional inspection',
      'Can I inspect both regions? Compare ten inputs and outcomes.',
      journey,
    )
    for (const f of guide.Flows) flowCard(grid, f.Title, f.Question, flowURL(f.ID))
    return
  }
  const [fid, sid, mode = 'decision', extra] = item.split('/')
  const f = guide.Flows.find((x) => x.ID === fid)
  const i = sid ? f?.Steps.findIndex((s) => s.ID === sid) : 0
  const d = f?.Steps[i]
  link('← All flows', flowURL(''), reader)
  if (!d || extra || !['decision', 'go', 'test', 'learn'].includes(mode)) {
    node('p', 'Unknown flow or decision.', reader)
    return
  }
  const id = fid + '/' + d.ID
  node('h1', f.Title, reader)
  node('p', f.Question, reader)
  const nav = node('nav', '', reader)
  nav.className = 'rail'
  f.Steps.forEach((s, n) => {
    const a = link(n + 1 + ' · ' + s.Title, flowURL(fid + '/' + s.ID), nav)
    if (i === n) a.setAttribute('aria-current', 'step')
  })
  const box = node('article', '', reader)
  node('h2', d.Actor + ' · ' + guide.Sources[d.Symbol].Kind, box)
  node('h3', d.Title, box)
  for (const [label, k] of [
    ['Decision', 'decision'],
    ['Go source', 'go'],
    ['Test evidence', 'test'],
    ['Learn Go', 'learn'],
  ]) {
    const a = link(label, flowURL(id + '/' + k), box)
    if (k === mode) a.setAttribute('aria-current', 'page')
  }
  if (mode === 'decision') {
    for (const k of ['Input', 'Output', 'Refusal']) {
      const p = node('p', '', box)
      node('b', k + ' · ', p)
      p.append(d[k])
    }
  } else if (mode === 'learn') node('p', d.Lesson, box)
  else {
    const k = mode === 'go' ? d.Symbol : d.Test
    node('h4', k, box)
    if (mode === 'test') observed(box, k)
    if (mode === 'test' && id === 'submission/preview') {
      for (const query of ['checkRegionalPreview', 'checkInspectionTask', 'TestRegionalPreviewExpires'])
        link('Inspect ' + query, { view: 'architecture', item: guide.Sources[k].Path, query }, box)
    }
    if (mode === 'test' && id === 'submission/custom') {
      const item = 'go-impl/examples/review/internal/previewtest/preview.go'
      link('Review inputs and expected results', { view: 'architecture', item, query: 'Cases' }, box)
      link('Compare application and kernel results', { view: 'architecture', item, query: 'Case.Compare' }, box)
    }
    renderCode(guide.Sources[k], box)
  }
  const s = sections.get(d.Reading)
  link('Draft context · ' + sectionTitle(s), sectionURL(s), box)
  if (mapping(d.Symbol)) link('Mapped requirement · ' + guide.Rules[d.Symbol].ID, readRule(d.Symbol), box)
  node('p', 'Integration gap · ' + f.Gap, box).className = 'notice'
  for (const o of guide.Coverage)
    if (o.Flow === id) link('Coverage · ' + o.ID, { view: 'coverage', item: o.ID, query: '' }, box)
  if (i) link('← Previous decision', flowURL(fid + '/' + f.Steps[i - 1].ID), reader)
  if (i + 1 < f.Steps.length) link('Next decision →', flowURL(fid + '/' + f.Steps[i + 1].ID), reader)
}

function showProtocol() {
  const [id = 'submit', mode = 'Rule'] = (item || 'submit').split('/')
  const p = guide.Protocol.find((x) => x.ID === id)
  const modes = { Rule: 'Protocol', Go: 'Go implementation', Gap: 'Integration gaps' }
  node('h1', 'Mission authorization', reader)
  if (!p || !Object.hasOwn(modes, mode)) {
    node('p', 'Unknown protocol selection.', reader)
    return
  }
  node(
    'p',
    'Read down for the direct OAuth path. Arrows cross actor boundaries. A dot marks work within one actor. These are protocol relationships, not Go calls.',
    reader,
  )
  const nav = node('nav', '', reader)
  nav.className = 'rail'
  for (const [k, v] of Object.entries(modes)) {
    const a = link(v, { item: id + '/' + k }, nav)
    if (k === mode) a.setAttribute('aria-current', 'page')
  }
  const layout = node('div', '', reader)
  layout.className = 'sequence'
  const lane = node('div', '', layout)
  const actors = ['Client', 'Issuer', 'Approver', 'Resource']
  const heads = node('div', '', lane)
  heads.className = 'actors'
  actors.forEach((a) => node('small', a, heads))
  for (const [i, x] of guide.Protocol.entries()) {
    if (x.ID === 'refresh') node('h2', 'Optional branches and later events', lane)
    const a = link('', { item: x.ID + '/' + mode }, lane)
    a.className = 'exchange'
    if (x === p) a.setAttribute('aria-current', 'step')
    const from = actors.indexOf(x.From),
      to = actors.indexOf(x.To)
    const track = node('div', '', a)
    track.className = 'track'
    const arrow = node('span', from === to ? '●' : from < to ? '▶' : '◀', track)
    arrow.style.left = 12.5 + 25 * Math.min(from, to) + '%'
    arrow.style.width = 25 * Math.abs(from - to) + '%'
    arrow.className = from === to ? 'self' : from < to ? 'right' : 'left'
    node('b', x.Title, a)
    node('small', x.From + (from === to ? ' · internal' : ' → ' + x.To), a)
  }
  const detail = node('article', '', layout)
  node('h2', modes[mode], detail)
  node('h3', p.Title, detail)
  node('p', p[mode], detail)
  if (mode !== 'Go') node('p', 'Go · ' + p.Go, detail)
  if (mode !== 'Gap') node('p', 'Gap · ' + p.Gap, detail).className = 'notice'
  link('Read ' + sections.get(p.Reading).Title, sectionURL(sections.get(p.Reading)), detail)
  if (p.Decision) link('Inspect Go decision →', flowURL(p.Decision), detail)
  if (p.Regional) link('Regional example · Step ' + p.Regional, inspect('', p.Regional), detail)
  for (const o of guide.Coverage)
    if (o.Topic === p.ID) link('Scenario · ' + o.ID, { view: 'coverage', item: o.ID, query: '' }, detail)
  if (!p.Regional && !p.Decision)
    node('p', 'No Go walkthrough linked for this interaction.', detail).className = 'meta'
}

function showFile() {
  link('← Architecture', { item: '' }, reader)
  node('h1', 'Go source', reader)
  node('p', 'Pinned reading index · A declaration alone does not demonstrate a protocol behavior.', reader)
  if (item === 'files') {
    for (const group of ['Library', 'Internal package', 'SQLite module', 'Test only']) {
      const box = node('details', '', reader)
      node('summary', group, box)
      for (const f of guide.Files) {
        const label = f.Path.includes('/sqlite/')
          ? 'SQLite module'
          : f.Kind === 'Implementation'
            ? 'Library'
            : f.Kind
        if (group === label) link(f.Path + ' · ' + f.Kind, { item: f.Path }, node('div', '', box))
      }
    }
    return
  }
  const f = guide.Files.find((f) => f.Path === item)
  link('All files', { item: 'files' }, reader)
  if (!f) {
    node('p', 'Unknown file.', reader)
    return
  }
  node('h3', f.Package + ' · ' + f.Kind, reader)
  for (const [key, src] of Object.entries(guide.Sources)) if (src.Path === item) flowLinks(key, reader)
  const select = node('select', '', reader)
  select.setAttribute('aria-label', 'Go declaration')
  node('option', 'Jump to declaration', select).value = ''
  for (const [name, line] of Object.entries(f.Names)) node('option', name, select).value = line
  renderCode({ ...f, Line: 1, End: f.Code.trimEnd().split('\n').length }, reader)
  select.onchange = () => {
    const line = reader.querySelector('[data-line="' + select.value + '"]')
    reader.querySelectorAll('.highlight').forEach((el) => el.classList.remove('highlight'))
    if (line) {
      line.classList.add('highlight')
      line.scrollIntoView({ block: 'center' })
    }
  }
  if (query && Object.hasOwn(f.Names, query)) {
    select.value = f.Names[query]
    requestAnimationFrame(() => {
      if (select.isConnected) select.onchange()
    })
  }
}

function requirementMeta(r, parent) {
  const a = r.Applicability
  const condition =
    a.capability ||
    (a.all_of ? 'All of ' + a.all_of.join(', ') : a.any_of ? 'Any of ' + a.any_of.join(', ') : a.kind)
  node('p', r.Role + ' · ' + r.Strength + ' · ' + condition, parent).className = 'meta'
  node('p', 'Profiles · ' + (r.Profiles?.join(', ') || 'None assigned'), parent).className = 'meta'
}
function requirementsList(rows, parent, title) {
  if (!rows.length) return
  const group = node('details', '', parent)
  node('summary', title + ' · ' + rows.length, group)
  const populate = () => {
    if (group.children.length > 1) return
    for (const r of rows) {
      const row = node('div', '', group)
      row.className = 'reading'
      marked(link('', { item: r.ID }, row), r.ID)
      node('small', guide.ByRequirement[r.ID] ? 'Partial Go evidence' : 'No reviewed Go mapping', row)
      requirementMeta(r, row)
    }
  }
  if (query && rows.length <= 25) {
    populate()
    group.open = true
  }
  group.ontoggle = () => {
    if (group.open) populate()
  }
}
function requirementDetail(r) {
  const article = node('article', '', reader)
  const s = sections.get(r.Section)
  node('h3', sectionTitle(s), article)
  node('code', r.ID, article)
  requirementMeta(r, article)
  node(
    'p',
    'No reviewed Go mapping for this requirement. Its presence in the manifest does not establish port coverage.',
    article,
  ).className = 'notice'
  prose(node('blockquote', '', article), s, r.Text)
  if (r.Reading && r.Reading !== r.Section)
    link('Read exact passage · ' + sections.get(r.Reading).Title, { item: r.Reading }, article)
  if (!r.Reading)
    node(
      'p',
      'No unique exact passage located. The manifest anchor is shown for context.',
      article,
    ).className = 'meta'
  link('Read manifest section · #' + r.Anchor, { item: r.Section }, article)
  node('p', s.Spec + ' · ' + s.Revision, article).className = 'meta'
}

function showCoverage() {
  node('h1', 'Coverage', reader)
  node(
    'p',
    'Planning and comparison records. A scenario describes the required end-to-end behavior. A linked Go example can demonstrate just one part.',
    reader,
  )
  const nav = node('nav', '', reader)
  nav.className = 'rail'
  const groups = {
    progress: 'Scenario progress',
    Scenario: '16 scenarios',
    Capability: '130 capabilities',
    Control: '39 regression controls',
    compare: '36 derivation comparisons',
  }
  const viaProgress = item.startsWith('progress/')
  const row = guide.Coverage.find((o) => o.ID === (viaProgress ? item.slice(9) : item))
  const group = row?.Kind || item || 'Scenario'
  for (const [key, label] of Object.entries(groups)) {
    const a = link(label, { item: key, query: '' }, nav)
    if (key === group) a.setAttribute('aria-current', 'page')
  }
  if (group === 'progress') return showProgress(reader)
  if (group === 'compare') return comparisons()
  if (!row) {
    const form = node('form', '', reader)
    form.className = 'controls'
    const input = node('input', '', form)
    input.type = 'search'
    input.placeholder = 'ID, milestone or term'
    input.value = query
    input.setAttribute('aria-label', 'Filter coverage')
    node('button', 'Filter', form)
    form.onsubmit = (e) => {
      e.preventDefault()
      jump({ query: input.value.trim() })
    }
    const entries = guide.Coverage.filter(
      (o) => o.Kind === group && [o.ID, o.Title, o.Milestone, o.Family, ...o.Criteria].some(matches),
    )
    if (!entries.length) node('p', 'No matching coverage rows.', reader)
    for (const o of entries) {
      const line = node('div', '', reader)
      line.className = 'reading'
      link(o.ID + ' · ' + o.Title, { item: o.ID }, line)
      if (o.Kind === 'Scenario') node('small', guide.Progress.Rows[o.ID].Stage, line)
      node('small', o.Milestone || 'Donor preservation', line)
    }
    return
  }
  link('← Filtered results', { item: viaProgress ? 'progress' : group }, reader)
  const box = node('article', '', reader)
  node('h2', row.Kind + ' · ' + row.ID + ' ' + row.Milestone + ' ' + row.Family, box)
  node('h3', row.Title, box)
  if (row.Kind === 'Scenario') {
    assessment(row.ID, box)
    node(
      'p',
      'TypeScript source leads · Inspect these locations as starting points. They do not prove all acceptance conditions or a passing run.',
      box,
    )
    for (const [n, pin] of [guide.FrozenTS, guide.ReviewedTS].entries()) {
      const line = row.Lines[n]
      node('h4', n ? 'Reviewed TypeScript' : 'Frozen TypeScript', box)
      if (!line) {
        node('p', 'Outside this baseline.', box)
        continue
      }
      node('code', row.Path + ':' + line + ' · ' + pin, box)
    }
    const interaction = guide.Protocol.find((x) => x.ID === row.Topic)
    link(
      'Related protocol topic · ' + interaction.Title,
      { view: 'protocol', item: row.Topic + '/Gap', query: '' },
      box,
    )
  }
  if (row.Kind === 'Capability') {
    node(
      'p',
      'Phase 3 comparison notes · Historical descriptions, without imported test results.',
      box,
    ).className = 'meta'
    for (const [label, pin, v] of [
      ['Frozen TypeScript', guide.FrozenTS, row.Frozen],
      ['Reviewed TypeScript', guide.ReviewedTS, row.Reviewed],
    ]) {
      node('h4', label + ' · ' + pin.slice(0, 9), box)
      node('p', v, box)
    }
  }
  node('h4', 'Go acceptance criteria · shared plan rows', box)
  for (const line of row.Criteria) node('p', line, box)
  if (row.Flow) {
    link('Related Go decision · ' + row.Flow, flowURL(row.Flow), box)
    node('p', 'Partial context only. End-to-end parity remains unverified.', box).className = 'notice'
  } else if (row.Kind !== 'Scenario')
    node('p', 'Gap · No end-to-end Go evidence mapped to this row.', box).className = 'notice'
  node('small', 'go-impl/COVERAGE_PLAN.md · ' + guide.Go, box)
}
function comparisons() {
  node('h3', 'Private derivation expectations', reader)
  node(
    'p',
    'Pinned fixture · Go, frozen TypeScript and reviewed TypeScript evaluate the same inputs. These are expected results, separate from actual runs and from proposal intake.',
    reader,
  )
  const select = node('select', '', reader)
  select.setAttribute('aria-label', 'Derivation example')
  for (const c of guide.Comparisons.cases) node('option', c.name, select).value = c.name
  const c = guide.Comparisons.cases.find((c) => c.name === query) || guide.Comparisons.cases[0]
  select.value = c.name
  select.onchange = () => jump({ query: select.value })
  const box = node('article', '', reader)
  node('p', 'Proposal · ' + list(c.proposal ?? null, 'Omitted'), box)
  node('p', 'Ceiling · ' + list(c.ceiling), box)
  const value = (x) => (Array.isArray(x) ? list(x) : x)
  for (const [label, pin, result, intake] of [
    ['Frozen TS', guide.FrozenTS, c.frozen, c.frozenIntakeError],
    ['Reviewed TS', guide.ReviewedTS, c.current, c.currentIntakeError],
    ['Go', guide.Go, c.goError || c.go],
  ]) {
    node('h4', label + ' · ' + pin.slice(0, 9), box)
    node('p', 'Derivation · ' + value(result), box)
    if (intake) node('p', 'Separate intake error · ' + intake, box)
  }
  for (const key of new Set([...(c.proposal || []), ...c.ceiling])) {
    const d = node('details', '', box)
    node('summary', key, d)
    node('pre', JSON.stringify(guide.Comparisons.entries[key], null, 2), d)
  }
  observed(box, 'TestDerivationInterop/' + c.name, 'go-impl/kernel/derivation_interop_test.go')
  link(
    'Read TestDerivationInterop',
    {
      view: 'architecture',
      item: 'go-impl/kernel/derivation_interop_test.go',
      query: 'TestDerivationInterop',
    },
    box,
  )
}

function observed(box, name, file) {
  const path = file || guide.Sources[name.split('/')[0]].Path
  const key =
    path.slice(0, path.lastIndexOf('/'))
      .replace(/^go-impl\/examples\/review(?=\/|$)/, 'example.org/review')
      .replace(/^go-impl/, 'mission-bound-authorization') + '::' + name
  const status = guide.Stale
    ? 'Stale receipt'
    : guide.Run?.Tests[key]?.toUpperCase() || 'No recorded result'
  link(status + ' · ' + name, { view: 'runs', item: '', query: key }, box)
}
function showRuns() {
  node('h1', 'Go test runs', reader)
  const r = guide.Run
  if (!r)
    return node(
      'p',
      'No run data embedded. Build with go run . -observe to record all Go modules.',
      reader,
    )
  if (guide.Stale)
    node(
      'p',
      'Stale receipt. The revision, source tree, toolchain or command differs. Results are withheld until you rerun go run . -observe.',
      reader,
    ).className = 'notice'
  node('p', 'Local observation · ' + r.Started + ' · ' + r.Toolchain, reader)
  node('p', 'Go revision · ' + r.Revision + ' · Tree · ' + r.Tree, reader)
  node('pre', r.Command, reader)
  if (guide.Stale) return
  node(
    'p',
    'Main module · ' +
      r.Modules['.'].toUpperCase() +
      ' / SQLite · ' +
      r.Modules['issuer/sqlite'].toUpperCase() +
      ' / Review example · ' +
      r.Modules['examples/review'].toUpperCase(),
    reader,
  )
  node(
    'p',
    'Each row records one named Go test or subtest. Parent tests count separately. A pass applies only to its assertions. These runs do not establish end-to-end conformance or execute TypeScript.',
    reader,
  )
  const form = node('form', '', reader)
  form.className = 'controls'
  const input = node('input', '', form)
  input.type = 'search'
  input.placeholder = 'Package or test'
  input.value = query
  input.setAttribute('aria-label', 'Filter tests')
  node('button', 'Filter', form)
  form.onsubmit = (e) => {
    e.preventDefault()
    jump({ query: input.value.trim(), item: '' })
  }
  link('Reset', { query: '', item: '' }, form)
  const entries = Object.entries(r.Tests).filter(([id]) =>
    query.includes('::') ? id === query : matches(id),
  )
  const nav = node('nav', '', reader)
  nav.className = 'rail'
  for (const status of ['', 'fail', 'skip', 'pass']) {
    const a = link(
      (status.toUpperCase() || 'All') + ' · ' + entries.filter(([, v]) => !status || status === v).length,
      { item: status },
      nav,
    )
    if (status === item) a.setAttribute('aria-current', 'page')
  }
  let last, group
  for (const [id, v] of entries) {
    if (item && v !== item) continue
    const [pkg, test] = id.split('::')
    if (pkg !== last) {
      last = pkg
      group = node('section', '', reader)
      node('h3', pkg, group)
    }
    const row = node('div', '', group)
    row.className = 'reading'
    const top = test.split('/')[0]
    const file = guide.Files.find(
      (f) =>
        f.Path.endsWith('_test.go') &&
        f.Path.slice(0, f.Path.lastIndexOf('/')) ===
          pkg.replace('mission-bound-authorization', 'go-impl').replace('example.org/review', 'go-impl/examples/review') &&
        Object.hasOwn(f.Names, top),
    )
    if (file) link(test, { view: 'architecture', item: file.Path, query: top }, row)
    else node('span', test, row)
    node('small', v.toUpperCase(), row)
  }
  if (!last) node('p', 'No matching results.', reader)
}

const expandedChanges = new Set()
function showMaintenance() {
  node('h1', 'Maintenance', reader)
  node(
    'p',
    'This build compares committed snapshots. Lessons, readings and run results still use reviewed revisions. Local edits and later commits are outside this report.',
    reader,
  )
  node(
    'p',
    'Scope covers go-impl/, src/, root drafts, manifests and the candidate gate. After fetching origin, run make refresh in go-field-guide/ to compare the checked-out Go branch with its pin and the reference and drafts on origin/main with theirs.',
    reader,
  )
  node(
    'p',
    'Review changed behavior before updating pins. Links open reviewed material. A moved line alone does not establish a behavior change. Direct matches can miss indirect dependencies.',
    reader,
  )
  const procedure = node('details', '', reader)
  node('summary', 'How to review a change', procedure)
  const list = node('ol', '', procedure)
  for (const step of [
    'Inspect affected readings, lessons and tests below. Check upstream behavior and refusal paths before updating the reviewed pins.',
    'Review changes to the scenario stages. Keep partial evidence separate from complete flows.',
    'Run make check, make observe and make refresh in go-field-guide, then run node browser-test.cjs.',
    'For significant changes, have two Astra judges independently check the learning path and the implementation evidence. Fix findings and recheck affected paths.',
  ])
    node('li', step, list)
  node(
    'p',
    'The weekly workflow runs on the default branch once installed. Local comparisons need an explicit refresh. Go drift fails CI. Reference and draft drift are advisory. See Continuous review in go-field-guide/README.md for topic branches.',
    procedure,
  )
  showProgress(reader, true)
  for (const c of guide.Drift) {
    const box = node('article', '', reader)
    node('h2', c.Name, box)
    node('p', 'Reviewed · ' + c.Reviewed, box)
    node('p', 'Compared · ' + c.Current, box)
    node(
      'h3',
      c.Changes.length
        ? c.Changes.length + ' changed ' + (c.Changes.length === 1 ? 'file' : 'files')
        : 'No file changes in scope',
      box,
    )
    for (const change of c.Changes) {
      const line = node('div', '', box)
      line.className = 'reading'
      node(
        'small',
        { A: 'Added', D: 'Deleted', M: 'Modified', T: 'Type changed' }[change.Status] || change.Status,
        line,
      )
      node('p', change.Path, line)
      const impacts = change.Impacts || []
      if (!impacts.length)
        node(
          'p',
          'Review file manually · No direct change to indexed evidence detected. Check for new or indirect behavior.',
          line,
        )
      else {
        const details = node('details', '', line)
        details.open = expandedChanges.has(change.Path)
        details.ontoggle = () => {
          if (details.isConnected) {
            if (details.open) expandedChanges.add(change.Path)
            else expandedChanges.delete(change.Path)
          }
        }
        node('summary', 'Inspect ' + impacts.length + ' affected items', details)
        for (const x of impacts) {
          const row = node('div', '', details)
          row.className = 'reading'
          node('b', x.Status + ' · ' + x.Kind + ' · ' + x.ID, row)
          if (x.Before || x.After)
            node(
              'p',
              'Line in reviewed / compared · ' + (x.Before || 'absent') + ' / ' + (x.After || 'absent'),
              row,
            )
          if (!x.Targets?.length) node('p', 'No direct guide link. Review coverage manually.', row)
          for (const target of x.Targets || []) {
            const pos = target.indexOf(':')
            const v = target.slice(0, pos),
              id = target.slice(pos + 1)
            if (v === 'journey')
              link(
                'Regional step ' + id,
                {
                  ...journey,
                  current: findCase('east'),
                  compare: null,
                  step: Number(id),
                  symbol: '',
                  tab: 'learn',
                },
                row,
              )
            else if (v === 'architecture') {
              const [path, name] = id.split('#')
              link('Reviewed source', { view: v, item: path, query: name }, row)
            } else if (v === 'flows') {
              link('Lesson · ' + id, flowURL(id + '/learn'), row)
              link('Test evidence', flowURL(id + '/test'), row)
            } else link(views[v] + ' · ' + id, { view: v, item: id, query: '', book: '' }, row)
          }
        }
      }
    }
  }
}

const ranks = ['Absent', 'Partial', 'Implemented', 'Tested', 'Independently verified']
function progressDelta(id) {
  const p = guide.Progress
  const prior = p.Previous[id]
  if (!prior) return 'First assessment'
  const n = ranks.indexOf(p.Rows[id].Stage) - ranks.indexOf(prior)
  return !n ? 'Unchanged' : (n > 0 ? 'Gained from ' : 'Lost from ') + prior
}
function showProgress(parent, compact = false) {
  const p = guide.Progress
  const ids = Object.keys(p.Rows).sort()
  const count = (term) => ids.filter((id) => progressDelta(id).startsWith(term)).length
  node('h2', 'Scenario progress', parent)
  node(
    'p',
    'Compared with guide ' +
      p.Baseline +
      ' · ' +
      count('Gained') +
      ' gained · ' +
      count('Lost') +
      ' lost · ' +
      count('First') +
      ' first assessments · ' +
      count('Unchanged') +
      ' unchanged',
    parent,
  )
  if (compact) {
    link('Inspect scenario progress', { view: 'coverage', item: 'progress', query: '' }, parent)
    return
  }
  node(
    'p',
    'Each stage describes the reviewed Go scenario. Absent means the integrated path is missing. Partial identifies a demonstrated step. Implemented requires a complete path, Tested requires a named scenario test, and independent verification requires a separate review. Run outcomes are reported separately.',
    parent,
  )
  const nav = node('nav', '', parent)
  nav.className = 'rail'
  for (const k of ['', ...ranks]) {
    const a = link(
      (k || 'All') + ' · ' + ids.filter((id) => !k || p.Rows[id].Stage === k).length,
      { query: k },
      nav,
    )
    if (query === k) a.setAttribute('aria-current', 'page')
  }
  let shown = 0
  for (const id of ids) {
    const r = p.Rows[id]
    if (query && query !== r.Stage) continue
    shown++
    const row = node('div', '', parent)
    row.className = 'reading'
    const o = guide.Coverage.find((o) => o.ID === id)
    link(id + ' · ' + o.Title, { item: 'progress/' + id }, row)
    node('small', r.Stage + ' · ' + progressDelta(id), row)
    node('p', r.Scope, row)
  }
  if (!shown) node('p', 'No scenarios at this stage.', parent)
}
function assessment(id, box) {
  const r = guide.Progress.Rows[id]
  node('h4', 'Go scenario · ' + r.Stage, box)
  node('p', r.Scope, box)
  if (r.Decision) {
    link('Inspect Go step · ' + r.Decision, flowURL(r.Decision), box)
    link('Step test evidence', flowURL(r.Decision + '/test'), box)
  }
  if (r.ScenarioTest) observed(box, r.ScenarioTest)
  else
    node('p', 'No whole-scenario test mapped. A step test cannot establish parity.', box).className =
      'notice'
  if (r.IndependentReview) node('p', 'Independent review · ' + r.IndependentReview, box)
  link('All scenario progress', { item: 'progress', query: '' }, box)
}
