import { createPublicKey, verify as verifySignature } from 'node:crypto';
import { expect, test, type Locator, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

/**
 * Functional gate: the verdicts, traces and counters this lab exists to teach.
 *
 * The a11y spec proves the page is reachable; this spec proves it is TRUE. Every
 * headline here is checked against something the page itself computed — the token
 * bytes it rendered, the numbers it printed — rather than against a string this
 * file happens to know. Both attacks and the control are driven end to end, in
 * both verifiers, so "the vulnerable one accepts, the correct one refuses, and it
 * says why" is asserted rather than assumed.
 */

// ---- helpers -------------------------------------------------------------------

function b64urlDecode(seg: string): string {
  return Buffer.from(seg.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

function decodeToken(token: string): { header: Record<string, unknown>; claims: Record<string, unknown>; sig: string } {
  const [h, p, s] = token.split('.');
  return {
    header: JSON.parse(b64urlDecode(h)) as Record<string, unknown>,
    claims: JSON.parse(b64urlDecode(p)) as Record<string, unknown>,
    sig: s ?? '',
  };
}

/** Load the app and wait for the async key generation + first verification. */
async function boot(page: Page): Promise<void> {
  await page.goto('.');
  await page.locator('#token-panel .tabs').waitFor();
  await page.locator('#result-panel .banner').first().waitFor();
}

/** The compact JWS the page is currently showing, read out of its own raw view. */
async function currentToken(page: Page): Promise<string> {
  await page.locator('.tab[data-view="raw"]').click();
  const text = await page.locator('.raw-token').innerText();
  return text.replace(/\s+/g, '');
}

async function openDecoded(page: Page): Promise<void> {
  await page.locator('.tab[data-view="decoded"]').click();
  await page.locator('#ta-header').waitFor();
}

/** Value cell of a status row, selected by its exact label. */
function statusRow(scope: Locator, label: string): Locator {
  return scope.locator(`.status-row:has(> .k:text-is(${JSON.stringify(label)}))`);
}

async function statusValue(scope: Locator, label: string): Promise<string> {
  const row = statusRow(scope, label);
  await expect(row).toHaveCount(1);
  const full = (await row.innerText()).trim();
  return full.slice(label.length).trim();
}

/**
 * Trace steps must partition into exactly the four statuses, and at most one step
 * may claim to be the one that decided the outcome.
 */
async function traceStats(scope: Locator): Promise<{
  total: number;
  pass: number;
  fail: number;
  skip: number;
  info: number;
  decisive: number;
}> {
  const steps = scope.locator('.trace-step');
  const total = await steps.count();
  const pass = await scope.locator('.trace-step.pass').count();
  const fail = await scope.locator('.trace-step.fail').count();
  const skip = await scope.locator('.trace-step.skip').count();
  const info = await scope.locator('.trace-step.info').count();
  const decisive = await scope.locator('.trace-step.decisive').count();
  expect(pass + fail + skip + info, 'every trace step carries exactly one status class').toBe(total);
  expect(total, 'a decision trace is never empty').toBeGreaterThan(0);
  expect(decisive, 'at most one step may be marked "decided here"').toBeLessThanOrEqual(1);
  return { total, pass, fail, skip, info, decisive };
}

const result = (page: Page): Locator => page.locator('#result-panel');
const headline = (scope: Locator): Locator => scope.locator('.headline').first();

// ---- 1. the genuine token ------------------------------------------------------

test('ordinary verification scopes local key selection', async ({ page }) => {
  await boot(page);
  const policy = page.locator('#policy-panel');
  await expect(policy).toContainText('The hardened demo uses the local key selected here.');
  await expect(policy).toContainText('ignores token-supplied key URLs (jku and x5u)');
  await expect(policy.getByRole('link', { name: 'RFC 8725 §3.10' })).toHaveAttribute(
    'href', 'https://www.rfc-editor.org/rfc/rfc8725.html#section-3.10',
  );
  await expect(result(page).locator('.headline')).toContainText('Signature verified and time-claim policy passed');
  const scan = await new AxeBuilder({ page }).include('#policy-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('ordinary verification explains format and acceptance scope', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  const result = page.locator('#result-panel');
  await expect(page.locator('#token-format-note')).toContainText('keeps the last value for a repeated name');
  await expect(page.locator('#token-format-note')).toContainText('This lab rejects any crit header and the b64 header extension.');
  await expect(page.locator('#token-format-note')).toContainText('JWS JSON serialization, detached payloads and unencoded payloads are outside this lab.');
  await expect(page.getByRole('button', { name: '✓ Hardened demo' })).toHaveAttribute('aria-pressed', 'true');
  await expect(result.locator('.headline')).toContainText('Signature verified and time-claim policy passed');
  await expect(result).toContainText('strict base64url and UTF-8');
  await expect(result).toContainText('no crit or explicit b64 header');
  await expect(page.locator('#policy-panel')).toContainText('independently bind a trusted issuer');
  await expect(result).toContainText('does not validate the issuer, audience or token type');
  await expect(result).toContainText('check for replay');
  await result.getByRole('button', { name: 'Copy summary' }).click();
  await expect(result.locator('#summary-copy-status')).toHaveText('Summary copied.');
  const summary = await page.evaluate(() => navigator.clipboard.readText());
  expect(summary).toContain('Verifier: Hardened demo verifier');
  expect(summary).toContain('Time claims (exp, nbf, iat): valid');
  expect(summary).toContain('does not validate the issuer, audience or token type');
  await result.getByRole('button', { name: /Compare both side by side/ }).click();
  await expect(result.getByRole('heading', { name: '✓ Hardened demo verifier' })).toBeVisible();
  await result.getByRole('button', { name: 'Copy summary' }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toContain('Hardened demo verifier: ACCEPT');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('does not validate the issuer, audience or token type');
  const scan = await new AxeBuilder({ page })
    .include('#result-panel')
    .include('#policy-panel')
    .include('#token-format-note')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);
});

test('keyboard focus stays in the JWT result while switching comparison views', async ({ page }) => {
  await boot(page);
  const panel = result(page);
  const heading = panel.getByRole('heading', { level: 2 });
  const headingNode = await heading.elementHandle();

  await panel.getByRole('button', { name: /Compare both side by side/ }).press('Enter');
  await expect(heading).toHaveText('3 · Result — side by side');
  await expect(heading).toBeFocused();

  await page.keyboard.press('Tab');
  const back = panel.getByRole('button', { name: /Back to single verifier/ });
  await expect(back).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(headline(panel)).toContainText('Signature verified and time-claim policy passed');
  await expect(heading).toHaveText('3 · Result');
  await expect(heading).toBeFocused();
  expect(await headingNode!.evaluate(node => node.isConnected)).toBe(true);
});

test('ordinary verification uses the key selected in the policy controls', async ({ page }) => {
  await boot(page);
  await openDecoded(page);
  const header = page.locator('#ta-header');
  const draft = JSON.parse(await header.inputValue()) as Record<string, unknown>;
  await header.fill(JSON.stringify({ ...draft, kid: 'classroom-label' }));
  await page.locator('[data-action="resign"]').click();
  await expect(headline(result(page))).toContainText('Signature verified and time-claim policy passed');
  expect(decodeToken(await currentToken(page)).header.kid).toBe('classroom-label');
  await expect(page.locator('#policy-panel')).toContainText('This exercise uses the one verification key selected here.');
  await expect(page.locator('#policy-panel')).toContainText('Applications with several configured candidates may use kid as a key-selection hint.');
});

test('ordinary clipboard controls announce the actual outcome without changing their names', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  const token = await currentToken(page);
  const copyToken = page.getByRole('button', { name: 'Copy token', exact: true });
  const copySummary = page.getByRole('button', { name: 'Copy summary', exact: true });
  await copyToken.focus();
  await copyToken.press('Enter');
  await expect(page.locator('#token-copy-status')).toHaveText('Token copied.');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(token);
  await expect(copyToken).toBeFocused();
  await page.evaluate(() => {
    navigator.clipboard.writeText = async () => { throw new Error('Clipboard denied'); };
  });
  await copyToken.press('Enter');
  await expect(page.locator('#token-copy-status')).toHaveText('Clipboard unavailable. The token was not copied.');
  await copySummary.focus();
  await copySummary.press('Enter');
  await expect(page.locator('#summary-copy-status')).toHaveText('Clipboard unavailable. The summary was not copied.');
  await expect(copySummary).toBeFocused();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(token);
});

test('a new verification retires the previous acceptance while the signature check is pending', async ({ page }) => {
  const issuedAt = new Date('2026-01-01T12:00:00Z');
  await page.clock.setFixedTime(issuedAt);
  await boot(page);
  const panel = result(page);
  await expect(headline(panel)).toContainText('Signature verified and time-claim policy passed');

  const genuine = decodeToken(await currentToken(page));
  expect(genuine.claims.exp).toBe(issuedAt.getTime() / 1000 + 3600);
  await page.clock.setFixedTime(Number(genuine.claims.exp) * 1000);
  await page.evaluate(() => {
    const verify = crypto.subtle.verify.bind(crypto.subtle);
    crypto.subtle.verify = async (...args: Parameters<SubtleCrypto['verify']>) => {
      await new Promise<void>(resolve => window.addEventListener('resume-classroom-verification', () => resolve(), { once: true }));
      return verify(...args);
    };
  });

  const verify = page.getByRole('button', { name: 'Verify this token' });
  const rules = page.getByText('Real-world defense rules (what these invariants mean in production)', { exact: true });
  await rules.click();
  await verify.press('Enter');
  await expect(panel.getByRole('status')).toContainText('Checking the current token and policy');
  const announcement = await panel.getByRole('status').elementHandle();
  expect(announcement).not.toBeNull();
  await expect(panel.getByRole('button', { name: 'Copy summary' })).toHaveCount(0);
  await expect(panel.locator('.banner')).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.evaluate(() => window.dispatchEvent(new Event('resume-classroom-verification')));
  await expect(headline(panel)).toContainText('Rejected');
  await expect(panel).toContainText('token expired');
  expect(await statusValue(panel, 'Signature check')).toContain('valid');
  expect(await announcement!.evaluate(node => node.isConnected)).toBe(true);
  expect(await announcement!.textContent()).toMatch(/Rejected.*token expired/i);
  await expect(verify).toBeFocused();
  await expect(rules.locator('..')).toHaveJSProperty('open', true);
});

test('a signed token without time bounds reports what was absent', async ({ page, context }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  await openDecoded(page);
  await page.locator('#ta-payload').fill(JSON.stringify({ sub: 'student', iat: 1000 }));
  await page.locator('[data-action="resign"]').click();
  const panel = result(page);
  await expect(panel.locator('.headline')).toContainText('Signature verified and time-claim policy passed');
  await expect(panel).toContainText('No exp or nbf claim was present.');
  await panel.getByRole('button', { name: 'Copy summary' }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toContain('No exp or nbf claim was present.');
  await page.getByText('Real-world defense rules', { exact: false }).click();
  await expect(page.locator('.defense-rules')).toContainText('the renewals service must reject it');
  const scan = await new AxeBuilder({ page }).include('#policy-panel').include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('genuine RS256 token: the headline matches the token the page actually rendered', async ({ page }) => {
  await boot(page);

  const token = await currentToken(page);
  const { header, claims, sig } = decodeToken(token);

  // The page's verdict is checked against the token IT produced, not a literal.
  expect(header.alg).toBe('RS256');
  expect(sig).not.toBe('');
  expect(await statusValue(result(page), 'Token claimed alg')).toBe(String(header.alg));
  expect(await statusValue(result(page), 'Verifier mode')).toContain('Hardened demo');

  await expect(headline(result(page))).toHaveText(/Signature verified and time-claim policy passed/);
  await expect(result(page).locator('.banner').first()).toHaveClass(/valid/);
  expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
  expect(await statusValue(result(page), 'Time claims (exp, nbf, iat)')).toBe('✓ valid');
  await expect(result(page).locator('.reason').first()).toHaveText(
    new RegExp(`valid ${header.alg} signature`),
  );

  // A clean accept means every trace step passed and nothing "decided" against it.
  const t = await traceStats(result(page));
  expect(t.fail).toBe(0);
  expect(t.pass).toBe(t.total);
  expect(t.decisive).toBe(0);

  // The claims are the ones the token carries, and it is genuinely not escalated.
  expect(claims.admin).toBe(false);
  expect(typeof claims.exp).toBe('number');
});

// ---- 2. attack: alg:none -------------------------------------------------------

test('alg:none SUCCEEDS against the vulnerable verifier, and the page says why', async ({ page }) => {
  await boot(page);
  await page.locator('[data-action="attack-none"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);

  // The forged token really is unsecured and really is escalated.
  const token = await currentToken(page);
  const { header, claims, sig } = decodeToken(token);
  expect(header.alg).toBe('none');
  expect(sig, 'an alg:none token ends in a bare trailing dot').toBe('');
  expect(claims.admin, 'the attack escalated the claim it says it escalated').toBe(true);
  expect(claims.role).toBe('admin');

  await expect(result(page).locator('.banner').first()).toHaveClass(/forged/);
  expect(await statusValue(result(page), 'Token claimed alg')).toBe(String(header.alg));
  expect(await statusValue(result(page), 'Verifier mode')).toContain('Vulnerable');
  // The signature was never checked — the page must not claim otherwise.
  expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');
  await expect(result(page).locator('.reason').first()).toHaveText(
    /skipped signature checking entirely and accepted it/,
  );

  // The causal chain explains the mechanism.
  const causal = result(page).locator('.causal');
  await expect(causal.locator('h3')).toHaveText(/alg:none — causal chain/);
  await expect(causal.locator('.chain')).toHaveText(/no signature is verified/);
  await expect(causal).toContainText('requires "none" to be on an explicit allowlist');

  const t = await traceStats(result(page));
  expect(t.decisive).toBe(1);
  await expect(result(page).locator('.trace-step.decisive')).toContainText(
    'alg:none → skip signature check',
  );
});

test('alg:none is REFUSED by the correct verifier, naming the invariant that caught it', async ({ page }) => {
  await boot(page);
  await page.locator('[data-action="attack-none"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);

  const forged = await currentToken(page);
  await page.locator('[data-action="contrast"]').click();
  await expect(headline(result(page))).toHaveText(/REJECTED AS EXPECTED/);

  // Same token bytes — only the verifier changed.
  expect(await currentToken(page)).toBe(forged);
  expect(await statusValue(result(page), 'Verifier mode')).toContain('Hardened demo');
  expect(await statusValue(result(page), 'Invariant that caught it')).toBe(
    'alg not in allowlist (invariant #1)',
  );
  await expect(result(page).locator('.reason').first()).toHaveText(
    /alg "none" is not in the verifier's accepted-algorithms allowlist/,
  );
  expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');

  const t = await traceStats(result(page));
  expect(t.decisive).toBe(1);
  await expect(result(page).locator('.trace-step.decisive')).toContainText('Claimed alg in allowlist?');
});

test('an explicitly allowlisted alg:none token is never reported as a valid signature', async ({ page }) => {
  await boot(page);
  await page.locator('[data-action="attack-none"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);
  await page.locator('[data-action="contrast"]').click();
  await expect(headline(result(page))).toHaveText(/REJECTED AS EXPECTED/);

  // The application opts in to `none`. It is now accepted — but as UNSECURED.
  await page.locator('input[data-action="alg"][data-alg="none"]').click();
  await expect(headline(result(page))).toHaveText(/ACCEPTED UNSECURED — NO SIGNATURE WAS CHECKED/);
  await expect(headline(result(page))).not.toHaveText(/Signature verified/);
  expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');
  await expect(result(page).locator('.banner').first()).toHaveClass(/forged/);
  await expect(result(page).locator('.reason').first()).toHaveText(/NO signature was checked/);
});

// ---- 3. attack: RS/HS key confusion --------------------------------------------

test('key confusion SUCCEEDS against the vulnerable verifier using the public key as the secret', async ({ page }) => {
  test.setTimeout(60_000);
  await boot(page);
  await page.locator('[data-action="attack-confusion"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);

  const token = await currentToken(page);
  const { header, claims, sig } = decodeToken(token);
  expect(header.alg, 'the forgery re-signed the token as HS256').toBe('HS256');
  expect(sig, 'unlike alg:none, this forgery carries a real MAC').not.toBe('');
  expect(claims.admin).toBe(true);

  expect(await statusValue(result(page), 'Token claimed alg')).toBe(String(header.alg));
  expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
  await expect(result(page).locator('.reason').first()).toHaveText(
    /a public value was used as a secret/,
  );

  const causal = result(page).locator('.causal');
  await expect(causal.locator('h3')).toHaveText(/RS\/HS key confusion — causal chain/);
  await expect(causal).toContainText('BEGIN PUBLIC KEY');
  await expect(causal).toContainText('type-incompatible with the HMAC path');

  const t = await traceStats(result(page));
  expect(t.decisive).toBe(1);
  await expect(result(page).locator('.trace-step.decisive')).toContainText('RS/HS confusion');
});

test('key confusion is REFUSED by the correct verifier, and both verdicts show side by side', async ({ page }) => {
  test.setTimeout(60_000);
  await boot(page);
  await page.locator('[data-action="attack-confusion"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);
  const forged = await currentToken(page);

  await page.locator('[data-action="contrast"]').click();
  await expect(headline(result(page))).toHaveText(/REJECTED AS EXPECTED/);
  expect(await currentToken(page)).toBe(forged);
  expect(await statusValue(result(page), 'Invariant that caught it')).toBe(
    'alg not in allowlist (invariant #1)',
  );

  // Side by side: one token, two implementations, opposite outcomes.
  await page.locator('[data-action="compare-on"]').click();
  await page.locator('.compare-grid').waitFor();
  expect(await currentToken(page)).toBe(forged);

  const cols = result(page).locator('.result-col');
  await expect(cols).toHaveCount(2);
  const correct = cols.nth(0);
  const vulnerable = cols.nth(1);
  await expect(correct.locator('.col-title')).toHaveText(/Hardened demo verifier/);
  await expect(vulnerable.locator('.col-title')).toHaveText(/Vulnerable verifier/);

  await expect(headline(correct)).toHaveText(/REJECTED AS EXPECTED/);
  await expect(headline(vulnerable)).toHaveText(/FORGED TOKEN ACCEPTED/);
  expect(await statusValue(correct, 'Signature')).toContain('not-checked');
  expect(await statusValue(vulnerable, 'Signature')).toBe('✓ valid');
  // Both columns judged the SAME token, so both must report the same claimed alg.
  const claimedCorrect = await statusValue(correct, 'Claimed alg');
  expect(claimedCorrect).toBe(await statusValue(vulnerable, 'Claimed alg'));
  expect(claimedCorrect).toBe(String(decodeToken(forged).header.alg));

  // The screen-reader summary must agree with the two banners.
  await expect(result(page).locator('.sr-only[role="status"]')).toHaveText(
    'Hardened demo verifier rejects; Vulnerable verifier accepts and is fooled.',
  );

  await traceStats(correct);
  await traceStats(vulnerable);
});

test('key confusion fails when the verifier does not hold the key the attacker MACed with', async ({ page }) => {
  test.setTimeout(60_000);
  await boot(page);
  await page.locator('[data-action="attack-confusion"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);

  // The forgery's "secret" is the RSA public key. Hand the verifier a different key
  // and the same broken code path rejects it — the attack is key-specific, not magic.
  await page.locator('input[data-action="heldkey"][data-key="ecPublic"]').click();
  await expect(headline(result(page))).toHaveText(/Rejected|REJECTED AS EXPECTED/);
  expect(await statusValue(result(page), 'Signature check')).toBe('⚠ invalid');
  await expect(result(page).locator('.reason').first()).toHaveText(/signature did not verify/);

  await page.locator('input[data-action="heldkey"][data-key="hmac"]').click();
  await expect(result(page).locator('.reason').first()).toHaveText(
    /HMAC with the genuine shared secret/,
  );
  expect(await statusValue(result(page), 'Signature check')).toBe('⚠ invalid');
});

// ---- 4. control: silent tamper -------------------------------------------------

test('silent tamper is refused by BOTH verifiers — the control that proves the point', async ({ page }) => {
  test.setTimeout(60_000);
  await boot(page);
  const genuine = await currentToken(page);
  await page.locator('[data-action="attack-tamper"]').click();
  await expect(headline(result(page))).toHaveText(/REJECTED AS EXPECTED/);

  const token = await currentToken(page);
  const before = decodeToken(genuine);
  const after = decodeToken(token);
  expect(after.claims.admin, 'the payload really was edited').toBe(true);
  expect(after.sig, 'the signature really was left untouched').toBe(before.sig);

  // Vulnerable verifier first — its broken paths still catch a plain forgery.
  expect(await statusValue(result(page), 'Verifier mode')).toContain('Vulnerable');
  expect(await statusValue(result(page), 'Signature check')).toBe('⚠ invalid');
  expect(await statusValue(result(page), 'Time claims (exp, nbf, iat)')).toContain('not-checked');
  await expect(result(page).locator('.causal .chain')).toHaveText(/It does NOT pass/);

  await page.locator('[data-action="contrast"]').click();
  await expect(result(page).locator('.reason').first()).toHaveText(
    /signature does not verify under the held RsaPublicKey/,
  );
  await expect(headline(result(page))).toHaveText(/REJECTED AS EXPECTED/);
  expect(await statusValue(result(page), 'Verifier mode')).toContain('Hardened demo');
  expect(await statusValue(result(page), 'Signature check')).toBe('⚠ invalid');

  // And side by side, so "rejected everywhere" is visible in one shot.
  await page.locator('[data-action="compare-on"]').click();
  await page.locator('.compare-grid').waitFor();
  const cols = result(page).locator('.result-col');
  await expect(headline(cols.nth(0))).toHaveText(/REJECTED AS EXPECTED/);
  await expect(headline(cols.nth(1))).toHaveText(/REJECTED AS EXPECTED/);
  expect(await statusValue(cols.nth(0), 'Signature')).toBe('⚠ invalid');
  expect(await statusValue(cols.nth(1), 'Signature')).toBe('⚠ invalid');
  await expect(result(page).locator('.sr-only[role="status"]')).toHaveText(
    'Hardened demo verifier rejects; Vulnerable verifier rejects.',
  );
});

test('hand-edited claims with the old signature are rejected, and the edit is visible in the diff', async ({ page }) => {
  await boot(page);
  const genuine = await currentToken(page);
  await openDecoded(page);

  const claims = JSON.parse(await page.locator('#ta-payload').inputValue()) as Record<string, unknown>;
  expect(claims.admin).toBe(false);
  claims.admin = true;
  await page.locator('#ta-payload').fill(JSON.stringify(claims, null, 2));
  await page.locator('[data-action="tamper"]').click();

  await expect(headline(result(page))).toHaveText(/REJECTED AS EXPECTED/);
  expect(await statusValue(result(page), 'Signature check')).toBe('⚠ invalid');
  await expect(result(page).locator('.causal h3')).toHaveText(/manual tamper — causal chain/);

  const token = await currentToken(page);
  expect(decodeToken(token).sig).toBe(decodeToken(genuine).sig);
  expect(decodeToken(token).claims.admin).toBe(true);
});

// ---- 5. the diff table is a real diff ------------------------------------------

test('the diff table lists exactly the fields that actually differ', async ({ page }) => {
  await boot(page);
  const genuine = await currentToken(page);
  await page.locator('[data-action="attack-none"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);
  const forged = await currentToken(page);

  await page.locator('.tab[data-view="diff"]').click();
  await page.locator('.diff-table').waitFor();

  const rows = page.locator('.diff-row');
  const total = await rows.count();
  const added = await page.locator('.diff-row.added').count();
  const removed = await page.locator('.diff-row.removed').count();
  const changed = await page.locator('.diff-row.changed').count();
  expect(added + removed + changed, 'every diff row is classified exactly once').toBe(total);

  // Recompute the expected diff from the two tokens the page itself rendered.
  const a = decodeToken(genuine);
  const b = decodeToken(forged);
  const expected = new Set<string>();
  const collect = (section: string, x: Record<string, unknown>, y: Record<string, unknown>): void => {
    for (const k of new Set([...Object.keys(x), ...Object.keys(y)])) {
      if (k in x && k in y && JSON.stringify(x[k]) === JSON.stringify(y[k])) continue;
      expected.add(`${section}.${k}`);
    }
  };
  collect('header', a.header, b.header);
  collect('claims', a.claims, b.claims);
  if (a.sig !== b.sig) expected.add('signature');

  const listed = new Set(
    await rows.evaluateAll((els) => els.map((el) => (el.firstElementChild as HTMLElement).innerText.trim())),
  );
  expect([...listed].sort()).toEqual([...expected].sort());
  expect(total).toBe(expected.size);

  // Specifically: alg was swapped and admin was escalated.
  expect(listed.has('header.alg')).toBe(true);
  expect(listed.has('claims.admin')).toBe(true);
  await expect(page.locator('.diff-row', { hasText: 'header.alg' })).toContainText('"none"');
});

// ---- 6. the verifier policy is what decides ------------------------------------

test('an empty allowlist accepts nothing — and the vulnerable verifier bypasses it under a different headline', async ({ page }) => {
  await boot(page);
  await expect(headline(result(page))).toHaveText(/Signature verified and time-claim policy passed/);

  // Remove the only allowlisted alg. The correct verifier now accepts nothing at all.
  await page.locator('input[data-action="alg"][data-alg="RS256"]').click();
  await expect(result(page).locator('.reason').first()).toHaveText(
    /policy accepts no algorithms — an empty\/missing allowlist means accept NOTHING/,
  );
  await expect(headline(result(page))).toHaveText('Rejected');
  expect(await statusValue(result(page), 'Invariant that caught it')).toBe(
    'required allowlist (invariant #1)',
  );
  expect(await statusValue(result(page), 'Token claimed alg')).toBe('—');
  const t = await traceStats(result(page));
  expect(t.total, 'an empty allowlist stops before the token is even parsed').toBe(1);
  expect(t.decisive).toBe(1);

  // The vulnerable verifier ignores the allowlist. That is a policy bypass, not a
  // forged signature, and the page must not conflate the two.
  await page.locator('[data-action="mode"][data-mode="vulnerable"]').click();
  await expect(headline(result(page))).toHaveText(/ACCEPTED OUTSIDE THE POLICY ALLOWLIST/);
  await expect(headline(result(page))).not.toHaveText(/FORGED TOKEN ACCEPTED/);
  expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
  await expect(result(page).locator('.reason').first()).toHaveText(
    /is NOT in the application's allowlist — this verifier never checked/,
  );
  await expect(result(page).locator('.trace-step.decisive')).toContainText(
    'Alg was on the application allowlist?',
  );
});

test('the correct verifier refuses to improvise when it holds no key for the token alg', async ({ page }) => {
  await boot(page);
  // Genuine RS256 token, but hand the verifier an EC public key instead.
  await page.locator('input[data-action="heldkey"][data-key="ecPublic"]').click();
  await expect(result(page).locator('.reason').first()).toHaveText(
    /the verifier holds no key for alg "RS256"/,
  );
  expect(await statusValue(result(page), 'Invariant that caught it')).toBe(
    'no held key for alg (type binding, invariant #3)',
  );
  expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');
  await expect(result(page).locator('.trace-step.decisive')).toContainText(
    'Verifier holds a key bound to this alg?',
  );
});

// ---- 7. genuinely re-signing under each algorithm ------------------------------

for (const [alg, keyId, keyKind] of [
  ['HS256', 'hmac', 'HmacKey'],
  ['ES256', 'ecPublic', 'EcPublicKey'],
] as const) {
  test(`re-signing as ${alg} verifies cleanly once the policy allows ${alg} and holds the ${keyKind}`, async ({ page }) => {
    test.setTimeout(60_000);
    await boot(page);
    await openDecoded(page);
    await page.locator('#ta-header').fill(JSON.stringify({ alg, typ: 'JWT' }, null, 2));
    await page.locator('[data-action="resign"]').click();

    // Same key policy as before: the token now names an alg the app never allowed.
    await expect(result(page).locator('.reason').first()).toHaveText(
      new RegExp(`alg "${alg}" is not in the verifier's accepted-algorithms allowlist`),
    );

    await page.locator(`input[data-action="heldkey"][data-key="${keyId}"]`).click();
    await page.locator(`input[data-action="alg"][data-alg="${alg}"]`).click();
    await expect(headline(result(page))).toHaveText(/Signature verified and time-claim policy passed/);

    const token = await currentToken(page);
    expect(decodeToken(token).header.alg).toBe(alg);
    expect(await statusValue(result(page), 'Token claimed alg')).toBe(alg);
    expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
    await expect(result(page).locator('.trace-step', { hasText: 'Routine chosen by KEY TYPE' })).toContainText(
      `using ${keyKind} → ${alg} routine`,
    );
    const t = await traceStats(result(page));
    expect(t.fail).toBe(0);
    expect(t.decisive).toBe(0);
  });
}

test('an expired token reports a VALID signature and INVALID claims, with numbers that agree', async ({ page }) => {
  await boot(page);
  await openDecoded(page);
  const claims = JSON.parse(await page.locator('#ta-payload').inputValue()) as Record<string, unknown>;
  const pastExp = 1_000_000;
  claims.exp = pastExp;
  await page.locator('#ta-payload').fill(JSON.stringify(claims, null, 2));
  await page.locator('[data-action="resign"]').click();

  await expect(result(page).locator('.reason').first()).toHaveText(/signature is valid but token expired/);
  await expect(headline(result(page))).toHaveText('Rejected');
  await expect(result(page).locator('.banner .icon')).toHaveText('✗');
  await expect(result(page).locator('.banner .icon')).toHaveAttribute('aria-hidden', 'true');
  // Signature and claim validity are reported separately, never collapsed.
  expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
  expect(await statusValue(result(page), 'Time claims (exp, nbf, iat)')).toBe('⚠ invalid');

  const detail = await statusValue(result(page), 'Claim detail');
  const m = detail.match(/exp=(\d+) <= now=(\d+(?:\.\d+)?)/);
  expect(m, `claim detail should print both clocks, got: ${detail}`).not.toBeNull();
  const [, expStr, nowStr] = m!;
  expect(Number(expStr), 'the exp echoed back is the one we signed').toBe(pastExp);
  expect(Number(nowStr), 'the verifier clock really is past that exp').toBeGreaterThan(pastExp);
  // ...and the token on screen carries that exact exp.
  expect(decodeToken(await currentToken(page)).claims.exp).toBe(pastExp);

  await expect(result(page).locator('.trace-step.decisive')).toContainText('Time claims (exp, nbf, iat) valid?');
});

// ---- 8. fail-closed input handling ---------------------------------------------

test('exact expiry and malformed NumericDate reject after real signing without conflating signature status', async ({ page }) => {
  await page.addInitScript(() => { Date.now = () => 1_000_000; }); // fixed 1000-second policy clock
  await boot(page);
  for (const timeClaims of [{ exp: 1000 }, { exp: '1000' }, { nbf: null }, { iat: '1000' }]) {
    await openDecoded(page);
    const claims = JSON.parse(await page.locator('#ta-payload').inputValue()) as Record<string, unknown>;
    delete claims.exp; delete claims.nbf; delete claims.iat;
    await page.locator('#ta-payload').fill(JSON.stringify({ ...claims, ...timeClaims }));
    await page.locator('[data-action="resign"]').click();
    const name = Object.keys(timeClaims)[0];
    await expect(result(page).locator('.reason').first()).toContainText(
      timeClaims.exp === 1000 ? 'exp=1000 <= now=1000' : `${name} must be a finite NumericDate number`,
    );
    expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
    expect(await statusValue(result(page), 'Time claims (exp, nbf, iat)')).toBe('⚠ invalid');
    const signed = decodeToken(await currentToken(page));
    expect(signed.claims[name]).toEqual((timeClaims as Record<string, unknown>)[name]);
  }
});

test('a verification result and its copied summary retain the time of that check', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.clock.setFixedTime(new Date(1_000_750));
  await boot(page);
  await openDecoded(page);
  await page.locator('#ta-payload').fill(JSON.stringify({ sub: 'fictional-student', exp: 1001 }));
  await page.locator('[data-action="resign"]').click();
  const panel = result(page);
  const time = panel.locator('#verification-time');
  await expect(headline(panel)).toContainText('Signature verified and time-claim policy passed');
  await expect(time).toContainText('Checked at 1000.75 seconds');
  const policy = panel.locator('#verification-time-policy');
  await expect(policy).toContainText('zero clock leeway');
  await expect(policy).toContainText('at nbf and expires at exp');

  await page.clock.setFixedTime(new Date(1_001_000));
  await expect(time).toContainText('Checked at 1000.75 seconds');
  await panel.getByRole('button', { name: 'Copy summary' }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText()))
    .toContain('Checked at 1000.75 seconds');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('zero clock leeway');

  await page.getByRole('button', { name: 'Verify this token' }).click();
  await expect(time).toContainText('Checked at 1001 seconds');
  await expect(panel.locator('.reason')).toContainText('exp=1001 <= now=1001');
  expect(await statusValue(panel, 'Signature check')).toBe('✓ valid');
  expect(await statusValue(panel, 'Time claims (exp, nbf, iat)')).toBe('⚠ invalid');
});

test('fractional NumericDate uses the browser clock without rounding down', async ({ page }) => {
  await page.addInitScript(() => { Date.now = () => 1_000_750; });
  await page.setViewportSize({ width: 390, height: 900 });
  await boot(page);
  for (const example of [
    { claims: { exp: 1000.5 }, detail: 'exp=1000.5 <= now=1000.75', status: '⚠ invalid' },
    { claims: { nbf: 1000.75 }, detail: 'Time bounds checked: nbf.', status: '✓ valid' },
    { claims: { nbf: 1000.8 }, detail: 'nbf=1000.8 > now=1000.75', status: '⚠ invalid' },
    { claims: { iat: 25.5 }, detail: 'iat format checked. The lab applies no token-age or freshness rule.', status: '✓ valid' },
  ]) {
    await openDecoded(page);
    await page.locator('#ta-payload').fill(JSON.stringify({ sub: 'fictional-student', ...example.claims }));
    await page.locator('[data-action="resign"]').click();
    await expect.poll(() => statusValue(result(page), 'Claim detail')).toContain(example.detail);
    expect(await statusValue(result(page), 'Signature check')).toBe('✓ valid');
    expect(await statusValue(result(page), 'Time claims (exp, nbf, iat)')).toBe(example.status);
  }
  const scan = await new AxeBuilder({ page }).include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the token editor fails closed on bad JSON and on an unsignable alg', async ({ page }) => {
  await boot(page);
  await openDecoded(page);
  const before = await currentToken(page);
  await openDecoded(page);

  await page.locator('#ta-header').fill('{ not json');
  await page.locator('[data-action="resign"]').click();
  await expect(page.locator('#token-panel .form-error')).toHaveText(/Header or payload is not valid JSON/);
  expect(await currentToken(page), 'a rejected edit must not replace the token').toBe(before);

  await openDecoded(page);
  await page.locator('#ta-header').fill(JSON.stringify({ alg: 'none' }));
  await page.locator('[data-action="resign"]').click();
  await expect(page.locator('#token-panel .form-error')).toHaveText(
    /alg:none has no signing key — use an attack launcher/,
  );
  expect(await currentToken(page)).toBe(before);
});

test('re-sign refuses non-object drafts and identifies unsupported algorithm names', async ({ page }) => {
  await boot(page);
  const before = await currentToken(page);
  await openDecoded(page);
  const header = page.locator('#ta-header');
  const payload = page.locator('#ta-payload');
  const headerText = await header.inputValue();
  const payloadText = await payload.inputValue();
  const error = page.locator('#token-panel .form-error');
  const resign = page.locator('[data-action="resign"]');
  await header.fill('null');
  await resign.click();
  await expect(error).toContainText('The header must be a JSON object.');
  await expect(header).toBeFocused();
  await header.fill(headerText);
  await payload.fill('[]');
  await resign.click();
  await expect(error).toContainText('The payload claims must be a JSON object.');
  await expect(payload).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await payload.fill(payloadText);
  await header.fill(JSON.stringify({ alg: 'classroom-unknown' }));
  await resign.click();
  await expect(error).toContainText('HS256, RS256, or ES256');
  await expect(page.locator('#result-panel')).toContainText('Draft edits are unverified');
  expect(await currentToken(page)).toBe(before);
  await openDecoded(page);
  await header.fill(headerText);
  await payload.fill(JSON.stringify({ sub: 'reader-1' }));
  await resign.click();
  await expect(page.locator('#result-panel')).toContainText('Signature verified and time-claim policy passed');
  expect(decodeToken(await currentToken(page)).claims.sub).toBe('reader-1');
});

test('a malformed pasted token is rejected at parse time, before any verification', async ({ page }) => {
  await boot(page);
  await page.locator('.tab[data-view="raw"]').click();
  for (const [token, segments] of [['not-a-token', 1], ['a.b.c.d', 4]] as const) {
    await page.locator('[data-action="paste-toggle"]').click();
    await page.locator('#paste-input').fill(token);
    await page.locator('[data-action="paste-apply"]').click();

    const raw = page.getByRole('region', { name: 'Raw JWT' });
    expect(await raw.textContent()).toBe(token);
    await expect(result(page).locator('.reason').first()).toHaveText(
      `expected 3 segments separated by '.', found ${segments}`,
    );
    expect(await statusValue(result(page), 'Invariant that caught it')).toBe(
      'structure: a compact JWS is header.payload.signature',
    );
    expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');
    expect(await statusValue(result(page), 'Time claims (exp, nbf, iat)')).toContain('not-checked');
  }

  // The decoded view says so too, rather than rendering half a token.
  await page.locator('.tab[data-view="decoded"]').click();
  await expect(page.locator('#token-panel')).toContainText('This token cannot be decoded');
});

// ---- 9. the guided tour, and its own counter -----------------------------------

test('the guided tour walks all 7 steps, and each step lands on the verdict it promises', async ({ page }) => {
  test.setTimeout(90_000);
  await boot(page);

  // The blurb's step count must match the tour the code actually contains.
  const blurb = await page.locator('#tour h2').innerText();
  const promised = Number(blurb.match(/(\d+) steps/)![1]);

  await page.locator('[data-action="tour-start"]').click();
  await expect(page.locator('#tour h2')).toHaveText(/step 1 of \d+/);
  const total = Number((await page.locator('#tour h2').innerText()).match(/of (\d+)/)![1]);
  expect(total, 'the advertised step count is the real one').toBe(promised);
  expect(await page.locator('#tour .tour-progress .dot').count()).toBe(total);

  const expected: RegExp[] = [
    /Signature verified and time-claim policy passed/,
    /REJECTED AS EXPECTED/, // silent tamper vs the vulnerable verifier
    /FORGED TOKEN ACCEPTED/, // alg:none vs the vulnerable verifier
    /REJECTED AS EXPECTED/, // alg:none vs the correct verifier
    /FORGED TOKEN ACCEPTED/, // key confusion vs the vulnerable verifier
    /REJECTED AS EXPECTED/, // key confusion vs the correct verifier
  ];
  expect(total).toBe(expected.length + 1); // + the closing side-by-side step

  for (let i = 1; i <= total; i++) {
    await expect(page.locator('#tour h2')).toHaveText(new RegExp(`step ${i} of ${total}`));
    // Progress dots: exactly one current, exactly i-1 done, none double-counted.
    const dots = page.locator('#tour .tour-progress .dot');
    expect(await dots.count()).toBe(total);
    expect(await page.locator('#tour .tour-progress .dot.on').count()).toBe(1);
    expect(await page.locator('#tour .tour-progress .dot.done').count()).toBe(i - 1);
    const prev = page.locator('[data-action="tour-prev"]');
    if (i === 1) await expect(prev, 'step 1 has nothing to go back to').toBeDisabled();
    else await expect(prev).toBeEnabled();

    if (i <= expected.length) {
      await expect(headline(result(page))).toHaveText(expected[i - 1]);
      await traceStats(result(page));
    } else {
      // Final step: both verifiers on the same forged token, side by side.
      await page.locator('.compare-grid').waitFor();
      const cols = result(page).locator('.result-col');
      await expect(cols).toHaveCount(2);
      await expect(headline(cols.nth(0))).toHaveText(/REJECTED AS EXPECTED/);
      await expect(headline(cols.nth(1))).toHaveText(/FORGED TOKEN ACCEPTED/);
    }

    if (i < total) await page.locator('[data-action="tour-next"]').click();
  }

  await expect(page.locator('[data-action="tour-next"]')).toHaveText(/Finish/);
  await page.locator('[data-action="tour-next"]').click();
  await expect(page.locator('[data-action="tour-start"]')).toBeVisible();
});

// ---- 10. README promises a user can see ----------------------------------------

test('the vulnerable verifier is labelled as broken wherever it is selected', async ({ page }) => {
  await boot(page);
  await expect(page.locator('.vuln-warning')).not.toHaveClass(/\bon\b/);
  await expect(page.locator('#policy-panel .hint').first()).toContainText(
    'matches it to a configured key',
  );

  await page.locator('[data-action="mode"][data-mode="vulnerable"]').click();
  await expect(page.locator('.vuln-warning')).toHaveClass(/\bon\b/);
  await expect(page.locator('.vuln-warning')).toContainText('DELIBERATELY BROKEN');
  await expect(page.locator('#policy-panel .hint').first()).toContainText(
    'ignores the policy below',
  );
  expect(await statusValue(result(page), 'Verifier mode')).toContain('Vulnerable');
});

test('three scripted attacks are offered, and each one changes the token', async ({ page }) => {
  test.setTimeout(60_000);
  await boot(page);
  await expect(page.locator('#attacks .launcher-card')).toHaveCount(3);
  const genuine = await currentToken(page);

  const seen = new Set<string>([genuine]);
  for (const action of ['attack-none', 'attack-confusion', 'attack-tamper']) {
    await page.locator(`[data-action="${action}"]`).click();
    await expect(result(page).locator('.causal')).toBeVisible();
    const token = await currentToken(page);
    expect(token, `${action} must produce a token of its own`).not.toBe(genuine);
    seen.add(token);
    await page.locator('[data-action="reset"]').click();
    await expect(headline(result(page))).toHaveText(/Signature verified and time-claim policy passed/);
    expect(await currentToken(page), 'reset restores the genuine token').toBe(genuine);
  }
  expect(seen.size, 'the three attacks are three distinct forgeries').toBe(4);
});

test('a shared scenario link reproduces the attack in a session with different keys', async ({ page, context }) => {
  test.setTimeout(90_000);
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  await page.locator('[data-action="attack-confusion"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);
  const forgedHere = await currentToken(page);

  await page.locator('[data-action="compare-on"]').click();
  await page.locator('.compare-grid').waitFor();
  await page.locator('[data-action="share"]').click();
  const link = await page.evaluate(() => navigator.clipboard.readText());
  expect(link).toContain('#s=');
  expect(page.url()).toBe(link);

  const recipient = await context.newPage();
  await recipient.goto(link);
  await recipient.locator('.compare-grid').waitFor();
  const cols = recipient.locator('#result-panel .result-col');
  await expect(cols).toHaveCount(2);
  await expect(headline(cols.nth(0))).toHaveText(/REJECTED AS EXPECTED/);
  await expect(headline(cols.nth(1))).toHaveText(/FORGED TOKEN ACCEPTED/);

  // Keys are per-session, so the bytes differ — the scenario, not the token, travels.
  const forgedThere = await currentToken(recipient);
  expect(forgedThere).not.toBe(forgedHere);
  expect(decodeToken(forgedThere).header.alg).toBe('HS256');
  expect(decodeToken(forgedThere).claims.admin).toBe(true);
  await recipient.close();
});

test('the copied summary says the same thing the result panel says', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  await page.locator('[data-action="attack-none"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);

  const reason = (await result(page).locator('.reason').first().innerText()).trim();
  const alg = await statusValue(result(page), 'Token claimed alg');
  await page.locator('[data-action="copy-summary"]').click();
  const summary = await page.evaluate(() => navigator.clipboard.readText());

  expect(summary).toContain('JWT Forge — what just happened');
  expect(summary).toContain('Scenario: alg:none');
  expect(summary).toContain(`Token claimed alg: ${alg}`);
  expect(summary).toContain('Verifier: Vulnerable verifier');
  expect(summary).toContain('Decision: ACCEPT (FOOLED)');
  expect(summary).toContain('Signature: not-checked');
  expect(summary).toContain(`Reason: ${reason}`);
});

function belongsToPage(resourceURL: string, pageURL: string): boolean {
  const resource = new URL(resourceURL);
  if (resource.protocol === 'data:') return true;
  return ['http:', 'https:', 'blob:'].includes(resource.protocol)
    && resource.origin === new URL(pageURL).origin;
}

test('privacy request boundary distinguishes own resources from external destinations', () => {
  for (const origin of ['http://localhost:4655', 'https://systemslibrarian.github.io']) {
    const pageURL = `${origin}/crypto-lab-jwt-forge/`;
    const pageHost = new URL(pageURL);
    for (const resource of [pageURL, `${pageURL}assets/index.js`, `blob:${origin}/fixture`, 'data:text/plain,fixture']) {
      expect(belongsToPage(resource, pageURL), resource).toBe(true);
    }
    for (const resource of [
      `${pageHost.protocol}//${pageHost.hostname}.attacker.invalid/crypto-lab-jwt-forge/`,
      `${origin}@attacker.invalid/crypto-lab-jwt-forge/`,
      'https://attacker.invalid/collect',
      'http://localhost:4656/collect',
      'blob:https://attacker.invalid/fixture',
    ]) {
      expect(belongsToPage(resource, pageURL), resource).toBe(false);
    }
  }
});

test('nothing leaves the page: no third-party requests, no persisted key material', async ({ page, baseURL }) => {
  test.setTimeout(60_000);
  expect(baseURL, 'privacy boundary requires the actual configured page URL').toBeTruthy();
  const offSite: string[] = [];
  page.on('request', (r) => {
    const u = r.url();
    if (!belongsToPage(u, baseURL!)) {
      offSite.push(u);
    }
  });

  await boot(page);
  await page.locator('[data-action="attack-confusion"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);
  await page.locator('[data-action="attack-none"]').click();
  await expect(headline(result(page))).toHaveText(/FORGED TOKEN ACCEPTED/);

  expect(offSite, 'keys and tokens never leave the browser').toEqual([]);
  const persisted = await page.evaluate(() => ({
    local: Object.keys(localStorage),
    session: Object.keys(sessionStorage),
  }));
  expect(persisted.local.filter((k) => k !== 'theme'), 'only the theme preference is stored').toEqual([]);
  expect(persisted.session).toEqual([]);
  await expect(page.locator('#token-panel .notwhat')).toContainText('Session keys stay in memory');
  await expect(page.locator('#token-panel .notwhat')).toContainText('contains the complete token');
  await expect(page.locator('#token-panel .notwhat')).toContainText('Not a JWE');
});

test('an edited token waits for a new signature before showing a verdict', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('#result-panel');
  const verify = page.locator('[data-action="verify"]');
  const name = page.locator('#ta-payload');
  await expect(panel).toContainText('Signature verified and time-claim policy passed');
  await expect(panel).toContainText('does not validate the issuer, audience or token type');
  await verify.click();
  const claims = JSON.parse(await name.inputValue());
  await name.fill(JSON.stringify({ ...claims, name: 'Reader' }));
  await expect(panel).toContainText('Draft edits are unverified');
  await expect(panel).not.toContainText('Signature verified');
  await expect(verify).toBeDisabled();
  await page.locator('[data-action="resign"]').click();
  await expect(verify).toBeEnabled();
  await expect(panel).toContainText('Signature verified and time-claim policy passed');
  const header = page.locator('#ta-header');
  await header.fill((await header.inputValue()) + ' ');
  await expect(panel).toContainText('Draft edits are unverified');
  await expect(verify).toBeDisabled();
  // A step of the Challenge asks students for this token: a genuine signature, but made for another service.
  await page.locator('#token-panel [data-action="reset"]').click();
  await name.fill(JSON.stringify({ ...JSON.parse(await name.inputValue()), aud: 'catalog' }));
  await expect(panel).toContainText('Draft edits are unverified');
  await page.locator('[data-action="resign"]').click();
  await expect(name).toHaveValue(/"aud": "catalog"/);
  await verify.click();
  await expect(panel).toContainText('Signature verified and time-claim policy passed');
  await expect(panel).toContainText('does not validate the issuer, audience or token type');
});

test('the verifier mode display follows the selection while a draft is paused', async ({ page }) => {
  await boot(page);
  await openDecoded(page);
  const policy = page.locator('#policy-panel');
  const hardened = policy.getByRole('button', { name: 'Hardened demo', exact: false });
  const vulnerable = policy.getByRole('button', { name: 'Vulnerable', exact: false });
  const verify = policy.getByRole('button', { name: 'Verify this token', exact: false });
  const claims = page.locator('#ta-payload');
  const text = JSON.stringify({ sub: 'classroom-reader' });
  await claims.fill(text);
  await expect(verify).toBeDisabled();
  await vulnerable.press('Space');
  await expect(vulnerable).toBeFocused();
  await expect(vulnerable).toHaveAttribute('aria-pressed', 'true');
  await expect(hardened).toHaveAttribute('aria-pressed', 'false');
  await expect(policy.locator('.vuln-warning')).toBeVisible();
  await expect(result(page)).toContainText('Draft edits are unverified');
  await expect(result(page).locator('.banner')).toHaveCount(0);
  await expect(verify).toBeDisabled();
  await expect(claims).toHaveValue(text);

  await hardened.press('Space');
  await expect(hardened).toBeFocused();
  await expect(hardened).toHaveAttribute('aria-pressed', 'true');
  await expect(policy.locator('.vuln-warning')).toBeHidden();
  await expect(verify).toBeDisabled();
  await page.locator('[data-action="resign"]').press('Enter');
  await expect(headline(result(page))).toContainText('Signature verified and time-claim policy passed');
  await expect(result(page)).toContainText('No exp or nbf claim was present.');
  const audit = await new AxeBuilder({ page }).include('#policy-panel').include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});

test('the built-in scenario link reports the actual clipboard outcome and keeps keyboard focus', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  const share = result(page).getByRole('button', { name: /Copy share link/ });
  const status = result(page).locator('#share-status');

  await share.press('Enter');
  await expect(status).toHaveText('Link copied.');
  await expect(share).toBeFocused();
  const link = await page.evaluate(() => navigator.clipboard.readText());
  expect(link).toBe(page.url());
  const descriptor = JSON.parse(Buffer.from(new URL(link).hash.slice(3), 'base64url').toString('utf8'));
  expect(descriptor).not.toHaveProperty('t');

  await page.evaluate(() => {
    navigator.clipboard.writeText = async () => { throw new Error('Clipboard denied'); };
  });
  await share.press('Enter');
  await expect(status).toHaveText('Clipboard unavailable. The link was not copied.');
  await expect(share).toBeFocused();
  await expect(status).toHaveAttribute('role', 'status');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(link);
  const scan = await new AxeBuilder({ page }).include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('sharing a classroom token explains what is copied and leaves the address alone', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await boot(page);
  await page.locator('#ta-payload').fill(JSON.stringify({ sub: 'classroom-reader' }));
  await page.locator('[data-action="resign"]').click();
  await expect(headline(result(page))).toContainText('Signature verified and time-claim policy passed');
  const token = await currentToken(page);
  const startingUrl = page.url();
  const share = result(page).locator('[data-action="share"]');
  await share.click();
  const link = await page.evaluate(() => navigator.clipboard.readText());
  expect(page.url()).toBe(startingUrl);
  const fragment = new URL(link).hash.slice('#s='.length);
  const descriptor = JSON.parse(Buffer.from(fragment, 'base64url').toString('utf8'));
  expect(descriptor.t).toBe(token);
  expect(decodeToken(descriptor.t).claims.sub).toBe('classroom-reader');
  await expect(share).toHaveAccessibleDescription(/complete token, including its readable claims/i);
  await expect(result(page).locator('#share-status')).toHaveText('Link copied.');
  await expect(share).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#result-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('denied classroom token clipboard access reports failure and leaves the address alone', async ({ page }) => {
  await page.addInitScript(() => {
    navigator.clipboard.writeText = async () => { throw new Error('Clipboard denied'); };
  });
  await boot(page);
  await page.locator('#ta-payload').fill(JSON.stringify({ sub: 'classroom-reader' }));
  await page.locator('[data-action="resign"]').click();
  await expect(headline(result(page))).toContainText('Signature verified and time-claim policy passed');
  const startingUrl = page.url();
  await result(page).locator('[data-action="share"]').click();
  await expect(result(page).locator('#share-status')).toHaveText('Clipboard unavailable. The link was not copied.');
  expect(page.url()).toBe(startingUrl);
});

test('the decoded viewer distinguishes a missing signature from an unsecured declaration', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await boot(page);
  const genuine = await currentToken(page);
  const [h, p] = genuine.split('.');
  const token = page.locator('#token-panel');
  const paste = async (value: string) => {
    await token.getByRole('tab', { name: 'raw' }).click();
    await token.getByRole('button', { name: 'Paste / load a token…' }).click();
    await token.locator('#paste-input').fill(value);
    await token.getByRole('button', { name: 'Inspect this token' }).click();
    await token.getByRole('tab', { name: 'decoded' }).click();
  };

  await paste(`${h}.${p}.`);
  await expect(token.locator('.sig-bytes')).toHaveText('(empty — no signature bytes supplied)');
  await expect(result(page).locator('.reason').first()).toContainText('requires a signature');
  await expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');

  await paste(`${h}.${p}`);
  await expect(token).toContainText('This token cannot be decoded');
  await expect(token.locator('.card.signature')).toHaveCount(0);
  await expect(result(page).locator('.reason').first()).toContainText('found 2');

  const nullHeader = Buffer.from('null').toString('base64url');
  await paste(`${nullHeader}.${p}.`);
  await expect(token).toContainText('This token cannot be decoded');
  await expect(result(page).locator('.reason').first()).toContainText('header is not a JSON object');

  const malformedUtf8 = Buffer.from([0xc3, 0x28]).toString('base64url');
  await paste(`${h}.${malformedUtf8}.`);
  await expect(result(page).locator('.reason').first()).toHaveText('payload does not decode to valid UTF-8');
  await expect(await statusValue(result(page), 'Signature check')).toContain('not-checked');

  await paste(genuine);
  await expect(token.locator('.sig-bytes')).toHaveText(genuine.split('.')[2]);
  await expect(headline(result(page))).toContainText('Signature verified and time-claim policy passed');
  const { violations } = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('ordinary re-sign identifies the rejected draft and preserves leading whitespace', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 860 });
  await boot(page);
  const editor = page.getByRole('tabpanel', { name: 'decoded' });
  const payload = editor.getByRole('textbox', { name: 'Payload (claims)' });
  const resign = editor.getByRole('button', { name: 'Re-sign with the demo key' });
  const previous = JSON.parse(await payload.inputValue());
  const invalid = '\n\n{"note":';

  await payload.fill(invalid);
  await resign.press('Enter');
  await expect(payload).toBeFocused();
  await expect(payload).toHaveAttribute('aria-invalid', 'true');
  await expect(payload).toHaveAccessibleDescription(/Check the payload/);
  await expect(payload).toHaveValue(invalid);
  const scan = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  const note = 'Classroom draft 📘';
  const valid = '\n\n' + JSON.stringify({ ...previous, note });
  await payload.fill(valid);
  await expect(payload).not.toHaveAttribute('aria-invalid');
  await expect(editor.getByRole('alert')).toHaveCount(0);
  await expect(page.locator('[data-action="verify"]')).toBeDisabled();
  await page.getByRole('tab', { name: 'raw', exact: true }).press('Enter');
  await page.getByRole('tab', { name: 'decoded', exact: true }).press('Enter');
  await expect(payload).toHaveValue(valid);

  await resign.press('Enter');
  await expect(headline(result(page))).toContainText('Signature verified and time-claim policy passed');
  expect(decodeToken(await currentToken(page)).claims.note).toBe(note);
});

test('a refused demo re-sign keeps the edited claims available for a keyboard retry', async ({ page }) => {
  await page.addInitScript(() => {
    const exportKey = crypto.subtle.exportKey.bind(crypto.subtle);
    crypto.subtle.exportKey = async (format, key) => {
      const result = await exportKey(format, key);
      if (format === 'spki' && key.type === 'public' &&
          key.algorithm.name === 'RSASSA-PKCS1-v1_5' && result instanceof ArrayBuffer) {
        Reflect.set(window, 'classroomRsaSpki', Array.from(new Uint8Array(result)));
      }
      return result;
    };
  });
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await boot(page);
  const editor = page.getByRole('tabpanel', { name: 'decoded' });
  const payload = editor.getByRole('textbox', { name: 'Payload (claims)' });
  const resign = editor.getByRole('button', { name: 'Re-sign with the demo key' });
  const oldSignature = await editor.locator('.sig-bytes').textContent();
  const draft = JSON.stringify({ ...JSON.parse(await payload.inputValue()), name: 'Classroom example' });
  await payload.fill(draft);
  await page.evaluate(() => {
    const original = crypto.subtle.sign.bind(crypto.subtle);
    crypto.subtle.sign = () => {
      crypto.subtle.sign = original;
      return Promise.reject(new DOMException('Classroom signing unavailable', 'OperationError'));
    };
  });

  await resign.press('Enter');
  await expect(editor.getByRole('alert')).toContainText('No new token was signed. Your edits are still here. Try Re-sign again.');
  await expect(payload).toHaveValue(draft);
  await expect(editor.locator('.sig-bytes')).toHaveText(oldSignature!);
  await expect(page.locator('[data-action="verify"]')).toBeDisabled();
  await expect(resign).toBeFocused();
  const audit = await new AxeBuilder({ page }).include('#token-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);

  await resign.press('Enter');
  await expect(editor.getByRole('alert')).toHaveCount(0);
  await expect(resign).toBeFocused();
  await expect(editor.locator('.sig-bytes')).not.toHaveText(oldSignature!);
  await expect(page.locator('#result-panel .headline')).toContainText('Signature verified and time-claim policy passed');
  const compact = await currentToken(page);
  expect(decodeToken(compact).claims.name).toBe('Classroom example');
  const [header, claims, signature] = compact.split('.');
  const spki = await page.evaluate(() => Reflect.get(window, 'classroomRsaSpki') as number[]);
  const publicKey = createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
  expect(verifySignature('sha256', Buffer.from(`${header}.${claims}`, 'ascii'), publicKey,
    Buffer.from(signature, 'base64url'))).toBe(true);
  expect(errors).toEqual([]);
});
