import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('token views follow keyboard tabs and preserve pending edits', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 900 });
  await page.goto('.');
  const tabs = page.getByRole('tablist', { name: 'Token views' });
  const selectedTab = tabs.getByRole('tab', { selected: true });
  const panel = page.getByRole('tabpanel');
  const payload = panel.getByRole('textbox', { name: 'Payload (claims)' });
  await expect(selectedTab).toHaveText('decoded');
  await expect(page.locator('#result-panel .headline')).toContainText('accepted by the lab policy');
  await payload.fill('{"name":"Classroom example"}');
  await expect(page.locator('[data-action="verify"]')).toBeDisabled();

  await selectedTab.focus();
  await page.keyboard.press('ArrowRight');
  await expect(selectedTab).toHaveText('diff');
  await expect(selectedTab).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect(selectedTab).toHaveText('raw');
  await expect(selectedTab).toBeFocused();
  await page.keyboard.press('End');
  await expect(selectedTab).toHaveText('diff');
  await page.keyboard.press('Home');
  await expect(selectedTab).toHaveText('raw');
  await page.keyboard.press('ArrowLeft');
  await expect(selectedTab).toHaveText('diff');
  await page.keyboard.press('ArrowLeft');
  await expect(selectedTab).toHaveText('decoded');
  await expect(panel).toHaveAccessibleName('decoded');
  await expect(tabs.locator('[tabindex="0"]')).toHaveCount(1);
  await page.keyboard.press('Tab');
  await expect(panel).toBeFocused();
  await expect(payload).toHaveValue('{"name":"Classroom example"}');
  await expect(page.locator('[data-action="verify"]')).toBeDisabled();

  const scan = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('demo re-signing keeps verification key selection independent', async ({ page }) => {
  await page.goto('.');
  const result = page.locator('#result-panel .headline');
  await expect(result).toContainText('accepted by the lab policy');
  const panel = page.getByRole('tabpanel', { name: 'decoded' });
  await expect(panel).toContainText('verifier still uses the separate key selection');
  await page.locator('[data-action="heldkey"][data-key="ecPublic"]').click();
  await expect(result).toContainText(/rejected/i);
  const payload = panel.getByRole('textbox', { name: 'Payload (claims)' });
  const claims = JSON.parse(await payload.inputValue());
  await payload.fill(JSON.stringify({ ...claims, name: 'Classroom example' }));
  await panel.getByRole('button', { name: 'Re-sign with the demo key' }).click();
  await expect(result).toContainText(/rejected/i);
  await page.locator('[data-action="heldkey"][data-key="rsaPublic"]').click();
  await expect(result).toContainText('accepted by the lab policy');
});
