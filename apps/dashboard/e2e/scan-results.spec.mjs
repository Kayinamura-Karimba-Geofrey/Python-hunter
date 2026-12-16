import { expect, test } from '@playwright/test';

async function startScan(page, target) {
  await page.getByRole('button', { name: 'Repositories', exact: true }).click();
  await page.getByRole('button', { name: 'Register Repository' }).click();
  await page.getByLabel('Target Path or GitHub Repo URL').fill(target);
  await page.getByRole('button', { name: 'Register & Start Scan' }).click();
}

test('shows results from the selected scan and identifies a newer failed job', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Username').fill('analyst');
  await page.getByLabel('Password').fill('dashboard-smoke-password');
  await page.getByRole('button', { name: 'Authenticate Session' }).click();
  await expect(page.getByText('No scans yet.')).toBeVisible();

  await startScan(page, 'findings');
  await expect(page.getByRole('status')).toContainText('Scan completed');
  await page.getByRole('button', { name: 'View scan findings' }).click();
  await expect(page.getByText('Broad Version Range: flask>=2.0.0')).toBeVisible();

  await startScan(page, 'clean');
  await expect(page.getByRole('status')).toContainText('Scan completed');
  await page.getByRole('button', { name: 'View scan findings' }).click();
  await expect(page.getByText('No security findings matching current filters.')).toBeVisible();

  const scan = page.getByLabel('Scan', { exact: true });
  const findingsRun = await scan.locator('option').filter({ hasText: /[/]findings ·/ }).getAttribute('value');
  await scan.selectOption(findingsRun);
  await expect(page.getByText('Broad Version Range: flask>=2.0.0')).toBeVisible();

  await startScan(page, 'failed');
  await expect(page.getByRole('status')).toContainText('Scan failed');
  await page.getByRole('button', { name: 'Dashboard', exact: true }).click();
  await page.getByLabel('Scan', { exact: true }).selectOption('');
  await expect(page.getByRole('alert')).toContainText('Results unavailable. Scan failed.');
  await expect(page.getByText('Security Score', { exact: true })).toHaveCount(0);

  await page.reload();
  await expect(page.getByRole('alert')).toContainText('Results unavailable. Scan failed.');
});
