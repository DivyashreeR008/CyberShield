import { expect, test } from '@playwright/test';

test.beforeAll(async ({ request }) => {
  const health = await request.get('/api/health');
  await expect(health, 'CyberShield API must be available').toBeOK();
  const { tables, aiMode } = await health.json();
  expect(aiMode).toBe('offline');
  for (const name of ['pull_requests', 'findings', 'scans']) {
    expect(tables[name], `Missing demo seed for ${name}`).toBeGreaterThan(0);
  }
});

test('dashboard shows metrics and recent scans', async ({ page }) => {
  await page.goto('/');
  for (const label of ['Open findings', 'Pull requests protected', 'Scans completed', 'Recent scans']) {
    await expect(page.getByText(label, { exact: true }).first()).toBeVisible();
  }
  await expect(page.locator('a[href^="/pulls/"]').first()).toBeVisible();
});

test('severity filters persist in the URL and Escape closes the finding', async ({ page }) => {
  await page.goto('/findings');
  const critical = page.getByRole('button', { name: 'Critical', exact: true });
  await critical.click();
  await expect(page).toHaveURL(/[?&]severity=critical(&|$)/);
  await page.reload();
  await expect(critical).toHaveAttribute('aria-pressed', 'true');
  const rows = page.locator('tbody tr');
  await expect(rows.first()).toBeVisible();
  for (const row of await rows.all()) await expect(row).toContainText(/critical/i);
  await rows.first().getByText('Critical', { exact: true }).click();
  const drawer = page.getByRole('dialog', { name: 'Finding details' });
  await expect(drawer).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(drawer).toBeHidden();
});

test('a recent pull request has findings and scan history', async ({ page }) => {
  await page.goto('/');
  await page.locator('a[href^="/pulls/"]').first().click();
  await expect(page).toHaveURL(/\/pulls\/.+/);
  await page.getByRole('button', { name: /Scan history/i }).click();
  await expect(page.getByText('completed', { exact: true }).first()).toBeVisible();
  await page.getByRole('button', { name: /^Findings/ }).click();
  await expect(page.getByRole('button', { name: /^All [1-9]/ })).toBeVisible();
});

test.describe('mobile layout', () => {
  test.use({ viewport: { width: 390, height: 844 } });
  for (const path of ['/', '/findings']) {
    test(`${path} fits the viewport after loading`, async ({ page }) => {
      await page.goto(path);
      const content = path === '/'
        ? page.locator('a[href^="/pulls/"]')
        : page.getByRole('button', { name: /^Critical .*\/100/ });
      await expect(content.first()).toBeVisible();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow).toBeLessThanOrEqual(0);
    });
  }
});
