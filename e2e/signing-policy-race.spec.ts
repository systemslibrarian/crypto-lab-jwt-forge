import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('an ordinary signature finishes against the policy selected while signing', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const result = page.locator('#result-panel');
  const panel = page.getByRole('tabpanel', { name: 'decoded' });
  await expect(result.locator('.headline')).toContainText('Signature verified');
  const payload = panel.getByRole('textbox', { name: 'Payload (claims)' });
  const draft = { ...JSON.parse(await payload.inputValue()), name: 'Policy change while signing' };
  await payload.fill(JSON.stringify(draft));

  await page.evaluate(() => {
    const sign = SubtleCrypto.prototype.sign;
    SubtleCrypto.prototype.sign = async function (...args: Parameters<typeof sign>) {
      SubtleCrypto.prototype.sign = sign;
      const signed = sign.apply(this, args);
      await new Promise<void>(resolve => {
        window.addEventListener('classroom-release-signature', () => resolve(), { once: true });
        document.body.dataset.signingPaused = 'true';
      });
      return signed;
    };
  });
  await panel.getByRole('button', { name: 'Re-sign with the demo key' }).press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-signing-paused', 'true');
  const ecKey = page.getByRole('radio', { name: 'EC public key (ES256)' });
  await ecKey.check();
  await expect(result.locator('.headline')).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event('classroom-release-signature')));
  await expect(result.locator('.headline')).toContainText('Rejected');
  await expect(result).toContainText(/no key for "RS256"/i);
  await expect(ecKey).toBeFocused();
  await page.getByRole('radio', { name: 'RSA public key (RS256)' }).check();
  await expect(result.locator('.headline')).toContainText('Signature verified');
  await expect(payload).toHaveValue(/Policy change while signing/);
  const scan = await new AxeBuilder({ page }).include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
