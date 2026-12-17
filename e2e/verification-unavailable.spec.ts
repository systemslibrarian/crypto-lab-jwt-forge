import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('an unavailable signature check reports no result and allows a keyboard retry', async ({ page }) => {
  const errors: Error[] = [];
  page.on('pageerror', error => errors.push(error));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const result = page.locator('#result-panel');
  const status = result.locator('#result-status');
  const verify = page.getByRole('button', { name: /Verify this token/ });
  await expect(status).toContainText('Signature verified and time-claim policy passed');

  await page.evaluate(() => {
    const verify = SubtleCrypto.prototype.verify;
    SubtleCrypto.prototype.verify = function () {
      SubtleCrypto.prototype.verify = verify;
      return Promise.reject(new DOMException('Classroom crypto provider unavailable', 'OperationError'));
    };
  });

  await verify.press('Enter');
  await expect(status).toContainText('Verification could not finish. No result is available for this check.');
  await expect(result.locator('#result-content')).toContainText('Press “Verify this token” to retry.');
  await expect(result.locator('.headline')).toHaveCount(0);
  await expect(result.getByRole('button', { name: 'Copy summary' })).toHaveCount(0);
  await expect(verify).toBeFocused();
  const { violations } = await new AxeBuilder({ page }).include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);

  await verify.press('Enter');
  await expect(status).toContainText('Signature verified and time-claim policy passed');
  await expect(result.getByRole('button', { name: 'Copy summary' })).toBeVisible();
  await expect(verify).toBeFocused();
  expect(errors).toEqual([]);
});
