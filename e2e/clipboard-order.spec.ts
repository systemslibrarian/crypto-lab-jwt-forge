import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a pending classroom copy cannot overwrite a later choice', async ({ page }) => {
  await page.addInitScript(() => {
    let writes = 0;
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (text: string) => {
          document.body.dataset.copyWrites = String(++writes);
          if (writes === 1) {
            await new Promise<void>(resolve => {
              Object.defineProperty(window, 'finishClassroomCopy', { value: resolve });
            });
          }
          document.body.dataset.copiedText = text;
        },
      },
    });
  });
  await page.goto('.');
  await page.locator('.tab[data-view="raw"]').press('Enter');
  const token = page.getByRole('button', { name: 'Copy token', exact: true });
  const summary = page.getByRole('button', { name: 'Copy summary', exact: true });
  const output = page.locator('#summary-copy-status');
  await token.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-copy-writes', '1');

  await summary.press('Space');
  await expect(summary).toBeFocused();
  await expect(output).toHaveText('A clipboard copy is still in progress. Try again when it finishes.');
  await expect(page.locator('body')).toHaveAttribute('data-copy-writes', '1');

  await page.evaluate(() => (Reflect.get(window, 'finishClassroomCopy') as () => void)());
  await expect(page.locator('#token-copy-status')).toHaveText('Token copied.');

  await summary.press('Space');
  await expect(output).toHaveText('Summary copied.');
  await expect(page.locator('body')).toHaveAttribute('data-copy-writes', '2');
  await expect(page.locator('body')).toHaveAttribute('data-copied-text', /^JWT Forge — what just happened/);
  await expect(summary).toBeFocused();

  const scan = await new AxeBuilder({ page }).setLegacyMode(true).include('#token-panel').include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
