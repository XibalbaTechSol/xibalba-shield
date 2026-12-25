import { test, expect } from '@playwright/test'
import { stubShieldApi } from './shieldFixture'

// Conformance audit for the unified Xibalba Shield UI (flat dark observability).
const CANON = {
  bg: 'rgb(11, 14, 19)',        // #0b0e13
  raise: 'rgb(17, 21, 29)',     // #11151d
  raise2: 'rgb(23, 28, 38)',    // #171c26
  accent: 'rgb(96, 165, 250)',  // #60a5fa
  text: 'rgb(230, 235, 242)',   // #e6ebf2
}

test.describe('Unified Shield UI design system & v0.7 agents', () => {
  test('uses canonical flat dark observability palette and renders Ontology v0.7.0', async ({ page }) => {
    await stubShieldApi(page)
    await page.goto('/')
    await expect(page.locator('.app-shell')).toBeVisible()
    await expect(page.getByText('ONTOLOGY v0.7.0').first()).toBeVisible()
    await expect(page.locator('.app-shell')).toHaveCSS('background-color', CANON.bg)
    await expect(page.locator('aside.rail')).toHaveCSS('background-color', CANON.raise)

    const tokenCheck = await page.evaluate(() => {
      const cs = getComputedStyle(document.documentElement)
      return {
        bg: cs.getPropertyValue('--bg').trim(),
        raise: cs.getPropertyValue('--bg-raise').trim(),
        raise2: cs.getPropertyValue('--bg-raise2').trim(),
        accent: cs.getPropertyValue('--accent').trim(),
      }
    })
    expect(tokenCheck).toEqual({
      bg: '#0b0e13',
      raise: '#11151d',
      raise2: '#171c26',
      accent: '#60a5fa',
    })
    expect(CANON.text).toBeTruthy()
  })

  for (const width of [390, 1280, 1600]) {
    test(`no horizontal overflow at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await stubShieldApi(page)
      await page.goto('/')
      await expect(page.locator('.app-shell')).toBeVisible()
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
      expect(overflow).toBeLessThanOrEqual(1)
    })
  }
})
