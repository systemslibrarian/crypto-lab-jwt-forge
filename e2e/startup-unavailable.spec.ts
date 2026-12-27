import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('key generation failure leaves an accessible startup status and no verdict', async ({ page }) => {
  const errors: Error[] = [];
  page.on('pageerror', error => errors.push(error));
  await page.addInitScript(() => {
    SubtleCrypto.prototype.generateKey = () =>
      Promise.reject(new DOMException('Classroom crypto provider unavailable', 'OperationError'));
  });
  await page.goto('.');
  const startup = page.locator('#startup-status');
  await expect(startup).toHaveAttribute('role', 'status');
  await expect(startup).toContainText('No token or verification result is available');
  await expect(startup).toContainText('reload to retry');
  await expect(page.locator('#result-content .headline')).toHaveCount(0);
  await expect(page.locator('#attacks')).toHaveAttribute('inert', '');
  const { violations } = await new AxeBuilder({ page }).include('#startup-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  expect(errors).toEqual([]);
});

test('the ordinary signature lesson replaces the status when startup succeeds', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('#result-status')).toContainText('Signature verified and time-claim policy passed');
  await expect(page.locator('#startup-status')).toBeHidden();
});
