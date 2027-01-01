// Optional development check. The generated page has no runtime dependencies.
const { chromium } = require('playwright-core')
const { pathToFileURL } = require('node:url')
const assert = require('node:assert/strict')
const file = pathToFileURL(__dirname + '/index.html').href

async function test(browser) {
  const page = await browser.newPage({ offline: true })
  page.setDefaultTimeout(3000)
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('request', (r) => {
    if (!r.url().startsWith('file:')) errors.push(r.url())
  })
  const at = (id) => page.locator('#' + id)
  const read = (id) => at(id).innerText()
  const visit = (hash) => page.goto(file + hash)
  const scroll = () => page.evaluate(() => scrollY)
  for (const width of [1280, 375, 320]) {
    await page.setViewportSize({ width, height: 800 })
    await page.emulateMedia({ colorScheme: width === 375 ? 'dark' : 'light' })
    await visit('#regions/east/5/draft')
    assert.equal(await at('panel').locator('blockquote em').first().textContent(), 'same type')
    const readings = []
    for (let i = 0; i < 6; i++) {
      await page.locator('#steps a').nth(i).click()
      readings.push(await at('panel').locator('h3').innerText())
      if (i === 1) {
        await at('panel').getByText('Mapped validation check', { exact: false }).click()
        assert.match(await at('panel').textContent(), /Draft processing step 3/)
      }
    }
    assert.equal(new Set(readings).size, 6)
    await page.locator('#steps a').nth(4).click()
    await at('draft').focus()
    await page.keyboard.press('ArrowRight')
    assert.equal(await page.locator('.highlight').count(), 2)
    await page.keyboard.press('End')
    assert.equal(await at('learn').getAttribute('aria-selected'), 'true')
    await at('compare').selectOption('empty')
    await at('case').selectOption('omitted')
    assert.match(await read('comparison'), /Omitted \(nil\).*\[\]/s)
    const ids = await at('case').locator('option').allTextContents()
    assert.equal(ids.length, 10)
    for (const name of ids) {
      const id = name.replaceAll(' ', '_')
      await at('case').selectOption(id)
      const refused = ['empty_ceiling', 'no_fallback', 'disjoint_action'].includes(id)
      assert.equal(await page.locator('#steps a').last().getAttribute('aria-disabled'), String(refused))
      if (refused) {
        assert.match(await read('outcome'), /both nil/)
        assert.doesNotMatch(await read('outcome'), /Missing/)
      }
      await at('test').click()
      assert.ok((await read('panel')).includes('TestRegionalDerivation/' + id))
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
    }
    await visit('#regions/west/6/draft')
    await page.waitForFunction(() => document.querySelector('#case').value === 'west')
    assert.match(await read('panel'), /records East/)
    for (const id of ['empty', 'omitted']) {
      await visit('#regions/' + id + '/6/learn')
      await page.waitForFunction((id) => document.querySelector('#case').value === id, id)
      assert.match(await read('panel'), /proposal comparison is skipped/)
    }
    await at('views').getByText('Specification').click()
    const search = async (q) => {
      await page.getByRole('searchbox').fill(q)
      await page.getByRole('searchbox').press('Enter')
    }
    for (const q of ['proposal_hash', 'proposal-validation', 'authorization-derivation']) {
      await search(q)
      assert.match(await read('reader'), /No mapped requirement/)
      assert.equal(await page.locator('#reader article a').count(), 0)
      assert.ok(await page.locator('.reading mark').count())
    }
    for (const q of ['Authority Proposal', 'authority-proposal']) {
      await search(q)
      await page.locator('.reading a').getByText('Authority Proposal', { exact: true }).first().click()
      assert.match(await read('reader'), /submitted.*is a proposal/s)
    }
    await search('resource-access.subset.exact-under-exact-literal')
    await page.locator('article a').first().click()
    assert.match(await read('reader'), /Actions[.].*Constraints[.]/s)
    const clause = page.url()
    await page.locator('article a').filter({ hasText: 'Inspect resourcePairRules.contains' }).click()
    assert.ok((await at('panel').boundingBox()).y < 400)
    await page.goBack()
    assert.equal(page.url(), clause)
    await page.goForward()
    for (const id of ['test', 'learn', 'go', 'draft']) {
      await at(id).click()
      assert.match(page.url(), /resourcePairRules.contains/)
      if (id === 'draft') assert.match(await read('panel'), /Resource Access \/ Subset Rule/)
    }
    await at('views').getByText('Architecture').click()
    await page.locator('.packages').getByText('Open (reference)', { exact: true }).click()
    await at('test').click()
    assert.match(await read('panel'), /No SQLite test/)
    assert.doesNotMatch(await read('panel'), /TestRegionalDerivation/)
    await at('go').click()
    assert.match(await read('panel'), /Open · Public API/)
    await at('case').selectOption('east')
    await at('views').getByText('Architecture').click()
    await page
      .locator('#reader article')
      .first()
      .getByText('SubmissionAdmission.Validate', { exact: true })
      .click()
    for (const id of ['draft', 'test', 'draft', 'go']) {
      await at(id).click()
      assert.match(page.url(), /SubmissionAdmission.Validate/)
      if (id === 'draft') assert.match(await read('panel'), /No draft requirement mapped/)
    }
    for (const name of [
      'submissionAdmission.validate',
      'submissionAdmission.validateEntry',
      'checkSubmissionTarget',
    ]) {
      await at('panel')
        .getByText('Calls → ' + name, { exact: true })
        .click()
      assert.ok(page.url().endsWith('/' + name))
    }
    await at('test').click()
    assert.match(await read('panel'), /TestSubmissionPayment/)
    for (const id of ['omitted', 'empty']) {
      await at('case').selectOption(id)
      await at('views').getByText('Architecture').click()
      const flow = await page.locator('#reader article').first().innerText()
      assert.equal(flow.includes('SubmissionAdmission.Validate'), id === 'empty')
      assert.doesNotMatch(flow, /validateEntry/)
      await at('views').getByText('Journeys').click()
    }
    await at('views').getByText('Search').click()
    const target = page.getByText('Case · both', { exact: true })
    await target.scrollIntoViewIfNeeded()
    const y = await scroll()
    await target.click()
    await page.goBack()
    await page.waitForFunction((y) => Math.abs(scrollY - y) < 2, y)
    await at('views').getByText('Architecture').click()
    await page.locator('.packages').getByText('ParseStrict', { exact: true }).click()
    assert.match(page.url(), /\/2\/go\/ParseStrict/)
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
    const nav = (label) => at('views').getByText(label, { exact: true }).click()
    await nav('Maintenance')
    await at('reader').getByText('Inspect scenario progress').click()
    await at('reader').getByText('Partial · 2', { exact: true }).click()
    await at('reader')
      .getByText(/^S01 ·/)
      .click()
    assert.match(await read('reader'), /No whole-scenario test/)
    await at('reader').getByText('← Filtered results').click()
    assert.equal(await page.locator('#reader .reading').count(), 2)
    await nav('Protocol')
    await at('reader').getByText('Return request_uri', { exact: true }).click()
    await at('reader').getByText('Integration gaps', { exact: true }).click()
    assert.match(page.url(), /par-response/)
    assert.equal(await page.locator('.exchange').count(), 20)
    await nav('Flows')
    assert.equal(await page.locator('.flow-card').count(), 9)
    await page.locator('.flow-card').filter({ hasText: 'Submission and candidate preview' }).click()
    await at('reader').getByText(/Preview a retained proposal/).click()
    assert.match(await read('reader'), /omitted proposal or \[\]/i)
    await at('reader').getByText('Go source', { exact: true }).click()
    assert.match(await read('reader'), /Submissions\.DeriveCandidate/)
    await at('reader').getByText('Test evidence', { exact: true }).click()
    for (const name of ['checkRegionalPreview', 'checkInspectionTask', 'TestRegionalPreviewExpires']) {
      await at('reader').getByText('Inspect ' + name, { exact: true }).click()
      await page.locator('#reader .highlight').first().waitFor()
      assert.match(page.url(), new RegExp(name))
      await page.goBack()
    }
    await at('reader').getByText('Next decision →').click()
    assert.match(await read('reader'), /64 pairs/)
    await at('reader').getByText('Test evidence', { exact: true }).click()
    assert.match(await read('reader'), /TestDeriveCandidateRefusals/)
    await at('reader').getByText('Next decision →').click()
    assert.match(await read('reader'), /Only read survives/)
    await at('reader').getByText('Test evidence', { exact: true }).click()
    assert.match(await read('reader'), /TestRetainedPreview/)
    for (const label of ['Review inputs and expected results', 'Compare application and kernel results']) {
      await at('reader').getByText(label, { exact: true }).click()
      await page.locator('#reader .highlight').first().waitFor()
      assert.match(page.url(), /previewtest/)
      await page.goBack()
    }
    await at('reader').getByText('← All flows').click()
    await page.locator('.flow-card').filter({ hasText: 'Private approver checks' }).click()
    await at('reader').getByText(/Recheck the disclosed terms/).click()
    assert.match(await read('reader'), /fresh review/)
    await at('reader').getByText('Test evidence', { exact: true }).click()
    assert.match(await read('reader'), /TestReviewBinding/)
    await at('reader').getByText('← All flows').click()
    await page.locator('.flow-card').nth(1).click()
    await at('reader').getByText('Test evidence', { exact: true }).click()
    const observed = await page.evaluate(() => !!guide.Run && !guide.Stale)
    if (observed) {
      await at('reader').getByText('PASS · TestParseStrictRejectsInvalidJSON', { exact: true }).click()
      assert.equal(await page.locator('#reader .reading').count(), 1)
      await at('reader').getByText('TestParseStrictRejectsInvalidJSON', { exact: true }).click()
      await page.locator('#reader .highlight').first().waitFor()
    }
    await nav('Coverage')
    await at('reader').getByText('36 derivation comparisons').click()
    if (observed) assert.match(await read('reader'), /PASS · TestDerivationInterop\//)
    await visit('#regions/east/5/draft?view=spec&id=core.submission.front-channel-refusal')
    await at('reader')
      .getByText(/Read exact passage/)
      .click()
    assert.match(page.url(), /submission-par-carriage/)
    await visit('#regions/east/5/test')
    if (observed) {
      await at('panel').getByText('PASS · TestRegionalDerivation/east', { exact: true }).click()
      assert.equal(await page.locator('#reader .reading').count(), 1)
      await at('reader').getByText('Reset', { exact: true }).click()
      assert.match(await read('reader'), /issuer\/sqlite/)
      assert.match(await read('reader'), /Review example · PASS/)
      assert.match(await read('reader'), /example\.org\/review\/retained/)
      assert.equal(await page.locator('#reader .reading:not(:has(a))').count(), 0)
      const missing = await page.evaluate(() => {
        const expected = guide.Flows.flatMap((f) =>
          f.Steps.map((d) => {
            const file = guide.Sources[d.Test].Path
            return (
              file.slice(0, file.lastIndexOf('/'))
                .replace(/^go-impl\/examples\/review(?=\/|$)/, 'example.org/review')
                .replace(/^go-impl/, 'mission-bound-authorization') +
              '::' +
              d.Test
            )
          }),
        )
        for (const c of guide.Comparisons.cases)
          expected.push('mission-bound-authorization/kernel::TestDerivationInterop/' + c.name)
        for (const c of guide.Cases)
          expected.push('mission-bound-authorization/kernel::TestRegionalDerivation/' + c.ID)
        return expected.filter((id) => !Object.hasOwn(guide.Run.Tests, id))
      })
      assert.deepEqual(missing, [])
    }
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
    console.log('Passed at ' + width + 'px')
  }
  assert.deepEqual(errors, [])
}

;(async () => {
  const browser = await chromium.launch({ channel: 'chrome' })
  try {
    await test(browser)
  } finally {
    await browser.close()
  }
})()
