import { test, expect } from '@playwright/test'
import { stubShieldApi } from './shieldFixture'

/* The mesh console is the operator surface for the tenant-only immunity loop:
 * feed metrics from /api/shield/mesh/status, promotion from the corroboration
 * queue, and retraction from the active promotions in the bundle tab. */

test.describe('Immunity Mesh console', () => {
  test('shows mesh status, promotes a candidate, and retracts a rule', async ({ page }) => {
    await stubShieldApi(page)
    await page.goto('/')
    await page.getByRole('button', { name: 'Immunity Mesh' }).click()

    await expect(page.getByRole('heading', { name: 'Immunity Mesh' })).toBeVisible()
    const antibodies = page.locator('article.metric').filter({ hasText: 'Antibodies' })
    await expect(antibodies).toContainText('6')
    await expect(page.getByText('bnd-0001')).toBeVisible()

    // The page sub-navigation and the workspace tabs both render tab roles;
    // the workspace tabs are the later pair.
    await page.getByRole('tab', { name: 'Promotion Queue' }).last().click()
    await expect(page.getByText('reverse_shell · 3 reporters')).toBeVisible()
    await page.getByRole('button', { name: 'Promote as escalate' }).click()
    await expect(page.getByText(/Promoted mesh-r-0002/)).toBeVisible()

    await page.getByRole('tab', { name: 'Bundle Versions' }).last().click()
    await expect(page.getByText('mesh-r-0001').first()).toBeVisible()
    page.once('dialog', (dialog) => dialog.accept())
    await page.getByRole('button', { name: 'Retract rule' }).click()
    await expect(page.getByText(/Retracted mesh-r-0001/)).toBeVisible()
  })
})
