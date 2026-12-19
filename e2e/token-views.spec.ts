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
  await expect(panel).toContainText('A repeated field displays its last value');
  await expect(panel).toContainText('the original compact header and payload segments');
  await expect(page.locator('#result-panel .headline')).toContainText('Signature verified and time-claim policy passed');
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

test('reset restores the genuine token and keeps keyboard focus in both views', async ({ page }) => {
  await page.goto('.');
  const result = page.locator('#result-panel .banner.valid');
  await expect(result).toBeVisible();

  const decoded = page.getByRole('tab', { name: 'decoded', exact: true });
  const raw = page.getByRole('tab', { name: 'raw', exact: true });
  const payload = page.getByRole('textbox', { name: 'Payload (claims)' });
  const genuinePayload = await payload.inputValue();
  await payload.fill(JSON.stringify({ ...JSON.parse(genuinePayload), name: 'Classroom example é' }));
  await page.getByRole('button', { name: 'Re-sign with the demo key' }).press('Enter');
  await expect(result).toBeVisible();

  const resetDecoded = page.getByRole('button', { name: 'Reset', exact: true });
  await resetDecoded.press('Enter');
  await expect(resetDecoded).toBeFocused();
  await expect(payload).toHaveValue(genuinePayload);
  await expect(result).toBeVisible();
  await expect(decoded).toHaveAttribute('aria-selected', 'true');

  await raw.press('Enter');
  const token = page.getByRole('region', { name: 'Raw JWT' });
  const original = await token.innerText();
  const resetRaw = page.getByRole('button', { name: 'Reset to genuine token' });
  await resetRaw.press('Enter');
  await expect(resetRaw).toBeFocused();
  await expect(token).toHaveText(original);
  await expect(result).toBeVisible();
  await expect(raw).toHaveAttribute('aria-selected', 'true');

  const scan = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('demo re-signing keeps verification key selection independent', async ({ page }) => {
  await page.goto('.');
  const result = page.locator('#result-panel .headline');
  await expect(result).toContainText('Signature verified and time-claim policy passed');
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
  await expect(result).toContainText('Signature verified and time-claim policy passed');
});

test('the raw paste form identifies the loaded verdict and keeps focus through validation', async ({ page }) => {
  const start = Date.parse('2026-12-14T12:00:00Z');
  await page.clock.setFixedTime(start);
  await page.goto('.');
  const result = page.locator('#result-panel');
  await expect(result.locator('.banner.valid')).toBeVisible();
  await page.getByRole('tab', { name: 'raw', exact: true }).press('Enter');
  const raw = (await page.getByRole('region', { name: 'Raw JWT' }).innerText()).trim();
  const toggle = page.getByRole('button', { name: /Paste \/ load/ });
  const input = page.getByRole('textbox', { name: /^Paste a compact JWS/ });
  const inspect = page.getByRole('button', { name: 'Inspect this token' });
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await toggle.press('Enter');
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(input).toHaveAccessibleDescription(/current result belongs to the loaded token/);
  await input.fill(' ');
  await inspect.press('Enter');
  await expect(input).toBeFocused();
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByRole('alert')).toHaveText('Enter a compact JWS before inspecting it.');
  const scan = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(scan.violations).toEqual([]);

  await input.fill(raw);
  await expect(input).not.toHaveAttribute('aria-invalid', 'true');
  const claims = JSON.parse(Buffer.from(raw.split('.')[1], 'base64url').toString('utf8'));
  await page.clock.setFixedTime(claims.exp * 1000);
  await inspect.press('Enter');
  await expect(page.locator('#result-heading')).toBeFocused();
  await expect(result.locator('.banner.valid')).toHaveCount(0);
  await expect(result).toContainText('token expired');
});

test('the editor declines to sign an unsupported payload encoding', async ({ page }) => {
  await page.goto('.');
  const panel = page.getByRole('tabpanel', { name: 'decoded' });
  const header = panel.getByRole('textbox', { name: 'Header' });
  const draft = JSON.stringify({ ...JSON.parse(await header.inputValue()), b64: false });
  await header.fill(draft);
  await panel.getByRole('button', { name: 'Re-sign with the demo key' }).click();
  await expect(panel.getByRole('alert')).toContainText('The b64 header is outside this lab');
  await expect(header).toHaveValue(draft);
  await expect(header).toBeFocused();
  await expect(page.locator('#result-panel .banner.valid')).toHaveCount(0);
});
