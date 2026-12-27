import { generateSessionKeys, type SessionKeys } from '../jwt/keys.ts';
import { sign } from '../jwt/sign.ts';
import { isJsonObject, unsupportedB64 } from '../jwt/parse.ts';
import { verifyCorrect } from '../jwt/verifyCorrect.ts';
import { verifyVulnerable } from '../jwt/verifyVulnerable.ts';
import type { AlgName, VerifierPolicy, VerifyResult, VerifierKey, JwtHeader, JwtClaims, SigningKey, TraceStep } from '../jwt/types.ts';
import { isAlgName } from '../jwt/types.ts';
import { base64urlDecodeToString, base64urlEncodeString } from '../jwt/base64url.ts';
import { attackAlgNone } from '../attacks/algNone.ts';
import { attackKeyConfusion } from '../attacks/keyConfusion.ts';
import { attackSilentTamper } from '../attacks/silentTamper.ts';
import type { AttackExplanation } from '../attacks/types.ts';

type HeldKeyId = 'rsaPublic' | 'hmac' | 'ecPublic';
type TokenView = 'raw' | 'decoded' | 'diff';
type ScenarioCode = 'genuine' | 'none' | 'confusion' | 'tamper' | 'token';

type DraftFieldId = 'ta-header' | 'ta-payload';

interface State {
  keys: SessionKeys;
  baseToken: string;
  currentToken: string;
  view: TokenView;
  acceptedAlgs: Set<AlgName>;
  heldKey: HeldKeyId;
  mode: 'correct' | 'vulnerable';
  result?: VerifyResult & { checkedAt: number };
  explanation?: AttackExplanation;
  flashPolicy: boolean;
  /** Inline error message for the token panel (replaces blocking alert()). */
  tokenError?: { message: string; field?: DraftFieldId };
  /** In-progress edits to the decoded JSON, preserved across tab switches. */
  draftHeader?: string;
  draftPayload?: string;
  /** Side-by-side comparison: run both verifiers on the same token. */
  compare: boolean;
  compareResults?: { correct: VerifyResult; vulnerable: VerifyResult };
  /** Guided lesson tour; undefined when not active. */
  tourIndex?: number;
  /** Which scenario produced the current token (for shareable links). */
  scenario: ScenarioCode;
}

let state: State;
let root: HTMLElement;
let verificationRevision = 0;
let signingRevision = 0;

const hardenedVerifierLabel = 'Hardened demo verifier';
const timePolicyNote = 'When time claims are evaluated, this lab uses zero clock leeway. A token can pass the time check at nbf and expires at exp.';
const verifierScope = 'The hardened demo verifier checks the signature policy and present time claims. This lab does not validate the issuer, audience or token type, check for replay, or decide what the token holder may access.';

function hasDrafts(): boolean {
  return state.draftHeader !== undefined || state.draftPayload !== undefined;
}

function prefersReducedMotion(): boolean {
  return typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/** Forget any in-progress edits/errors when the token is replaced wholesale. */
function clearDrafts(): void {
  ++signingRevision;
  state.draftHeader = undefined;
  state.draftPayload = undefined;
  state.tokenError = undefined;
}

function heldKeyWrapper(): VerifierKey {
  switch (state.heldKey) {
    case 'rsaPublic': return state.keys.rsaPublic;
    case 'hmac': return state.keys.hmac;
    case 'ecPublic': return state.keys.ecPublic;
  }
}

function buildPolicy(): VerifierPolicy {
  return {
    acceptedAlgs: state.acceptedAlgs,
    keys: [heldKeyWrapper()],
    nowSeconds: Date.now() / 1000,
  };
}

function decodeUnsafe(token: string): { header: JwtHeader; claims: JwtClaims; sig: string } | null {
  try {
    const segments = token.split('.');
    if (segments.length !== 3) return null;
    const [h, p, sig] = segments;
    const header: unknown = JSON.parse(base64urlDecodeToString(h));
    const claims: unknown = JSON.parse(base64urlDecodeToString(p));
    if (!isJsonObject(header) || !isJsonObject(claims)) return null;
    return { header: header as JwtHeader, claims: claims as JwtClaims, sig };
  } catch {
    return null;
  }
}

// ---- Shareable scenario links --------------------------------------------------
//
// Keys are per-session, so we cannot share token *bytes* and expect them to verify in
// someone else's session. Instead we share a scenario DESCRIPTOR (attack + mode +
// policy + view) and re-derive the token against the recipient's freshly generated
// base token — so the alg:none / confusion "aha" reproduces faithfully. Custom tokens
// (manual edits / paste) fall back to embedding the literal token string.

interface ScenarioPayload {
  s: ScenarioCode;
  m: 'c' | 'v';
  a: string[];
  k: string;
  cmp: 0 | 1;
  v: string;
  t?: string;
}

function buildShareUrl(): string {
  const payload: ScenarioPayload = {
    s: state.scenario,
    m: state.mode === 'correct' ? 'c' : 'v',
    a: [...state.acceptedAlgs],
    k: state.heldKey,
    cmp: state.compare ? 1 : 0,
    v: state.view,
  };
  if (state.scenario === 'token') payload.t = state.currentToken;
  const code = base64urlEncodeString(JSON.stringify(payload));
  const base = location.href.split('#')[0];
  return `${base}#s=${code}`;
}

function readScenarioHash(): ScenarioPayload | null {
  const m = location.hash.match(/^#s=(.+)$/);
  if (!m) return null;
  try {
    const obj = JSON.parse(base64urlDecodeToString(m[1])) as ScenarioPayload;
    return obj && typeof obj === 'object' ? obj : null;
  } catch {
    return null;
  }
}

const HELD_KEYS: HeldKeyId[] = ['rsaPublic', 'hmac', 'ecPublic'];
const VIEWS: readonly TokenView[] = ['raw', 'decoded', 'diff'];
const SCENARIOS: ScenarioCode[] = ['genuine', 'none', 'confusion', 'tamper', 'token'];

async function applyScenario(p: ScenarioPayload): Promise<void> {
  state.mode = p.m === 'v' ? 'vulnerable' : 'correct';
  if (Array.isArray(p.a)) {
    const algs = p.a.filter((x): x is AlgName => isAlgName(x));
    state.acceptedAlgs = new Set<AlgName>(algs);
  }
  if (HELD_KEYS.includes(p.k as HeldKeyId)) state.heldKey = p.k as HeldKeyId;
  if (VIEWS.includes(p.v as TokenView)) state.view = p.v as TokenView;
  state.compare = p.cmp === 1;
  state.scenario = SCENARIOS.includes(p.s) ? p.s : 'genuine';

  switch (state.scenario) {
    case 'none': {
      const r = attackAlgNone(state.baseToken);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      break;
    }
    case 'confusion': {
      const r = await attackKeyConfusion(state.baseToken, state.keys.rsaPublicKeyPem);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      break;
    }
    case 'tamper': {
      const r = attackSilentTamper(state.baseToken);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      break;
    }
    case 'token': {
      state.currentToken = typeof p.t === 'string' && p.t ? p.t : state.baseToken;
      state.explanation = undefined;
      break;
    }
    case 'genuine':
    default:
      state.currentToken = state.baseToken;
      state.explanation = undefined;
  }
}

// ---- Verification --------------------------------------------------------------

async function runVerification(): Promise<void> {
  const revision = ++verificationRevision;
  if (hasDrafts()) {
    renderPolicyPanel();
    return;
  }
  const resultContent = root.querySelector('#result-content')!;
  const focusWasInResult = resultContent.contains(document.activeElement);
  state.result = undefined;
  state.compareResults = undefined;
  renderResultPanel('checking');
  if (focusWasInResult) {
    root.querySelector<HTMLElement>('#result-heading')!.focus({ preventScroll: true });
  }
  const policy = buildPolicy();
  const token = state.currentToken;
  let result: VerifyResult;
  let comparison: State['compareResults'];
  try {
    if (state.compare) {
      const [correct, vulnerable] = await Promise.all([
        verifyCorrect(token, policy),
        verifyVulnerable(token, policy),
      ]);
      comparison = { correct, vulnerable };
      result = state.mode === 'correct' ? correct : vulnerable;
    } else {
      result = state.mode === 'correct'
        ? await verifyCorrect(token, policy)
        : await verifyVulnerable(token, policy);
    }
  } catch {
    if (revision === verificationRevision) renderResultPanel('unavailable');
    return;
  }
  if (revision !== verificationRevision) return;
  state.compareResults = comparison;
  state.result = { ...result, checkedAt: policy.nowSeconds };

  // Flash the policy panel when an invariant in the policy caught a forgery.
  state.flashPolicy =
    state.result.decision === 'reject' && !!state.result.invariantTriggered && state.mode === 'correct';

  renderPolicyPanel();
  renderResultPanel();
}

// ---- Token panel ---------------------------------------------------------------

function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function renderTokenPanel(): void {
  const panel = root.querySelector('#token-panel')!;
  const decoded = decodeUnsafe(state.currentToken);
  const draftErrorAttrs = (field: DraftFieldId): string => state.tokenError?.field === field
    ? ' aria-invalid="true" aria-describedby="decoded-token-error"'
    : '';

  const tabs = VIEWS
    .map(
      (v) =>
        `<button class="tab" role="tab" id="token-tab-${v}" data-action="view" data-view="${v}" aria-controls="token-view" aria-selected="${state.view === v}" tabindex="${state.view === v ? 0 : -1}">${v}</button>`,
    )
    .join('');

  let body = '';
  if (state.view === 'raw') {
    const segments = state.currentToken.split('.');
    const [h, p, s] = segments;
    const rawDisplay = segments.length === 3
      ? `<span class="seg-h">${esc(h)}</span><span class="dot">.</span><span class="seg-p">${esc(p)}</span><span class="dot">.</span><span class="seg-s">${esc(s)}</span>`
      : esc(state.currentToken);
    body = `
      <div class="raw-token" role="region" tabindex="0" aria-label="Raw JWT">${rawDisplay}</div>
      <div class="btn-row">
        <button class="btn secondary" data-action="copy">Copy token</button>
        <button class="btn secondary" data-action="paste-toggle" aria-expanded="false" aria-controls="paste-area">Paste / load a token…</button>
        <button class="btn secondary" data-action="reset">Reset to genuine token</button>
      </div>
      <p class="hint" id="token-copy-status" role="status"></p>
      <div id="paste-area" hidden style="margin-top:.6rem">
        <label for="paste-input" style="font-size:.8rem;color:var(--muted)">Paste a compact JWS (header.payload.signature)</label>
        <p class="hint" id="paste-note">The current result belongs to the loaded token until you choose “Inspect this token”. Use only classroom tokens.</p>
        <textarea id="paste-input" aria-describedby="paste-note paste-error" rows="3" style="width:100%;font-family:monospace"></textarea>
        <div class="btn-row"><button class="btn" data-action="paste-apply">Inspect this token</button></div>
        <p id="paste-error" class="form-error" role="alert"></p>
      </div>
      ${state.tokenError ? `<p class="form-error" role="alert">⚠ ${esc(state.tokenError.message)}</p>` : ''}`;
  } else if (state.view === 'decoded') {
    if (!decoded) {
      body = `<p class="hint">This token cannot be decoded. The viewer needs three compact segments and valid JSON objects for the header and payload. See the decision trace for the rejection reason.</p>`;
    } else {
      const signatureText = decoded.sig || (decoded.header.alg === 'none'
        ? '(empty — header declares alg:none)'
        : '(empty — no signature bytes supplied)');
      body = `
      <p class="hint">These editors show parsed JSON. A repeated field displays its last value. The verifier checks the original compact header and payload segments, including their original bytes.</p>
      <div class="cards">
        <div class="card header">
          <div class="card-h" id="lbl-header">Header</div>
          <label for="ta-header">JSON — controls the <code>alg</code></label>
          <textarea id="ta-header" aria-labelledby="lbl-header" spellcheck="false"${draftErrorAttrs('ta-header')}></textarea>
        </div>
        <div class="card payload">
          <div class="card-h" id="lbl-payload">Payload (claims)</div>
          <label for="ta-payload">JSON — try setting <code>admin</code> or <code>exp</code></label>
          <textarea id="ta-payload" aria-labelledby="lbl-payload" spellcheck="false"${draftErrorAttrs('ta-payload')}></textarea>
        </div>
        <div class="card signature">
          <div class="card-h">Signature</div>
          <div class="sig-bytes">${esc(signatureText)}</div>
        </div>
      </div>
      ${state.tokenError ? `<p id="decoded-token-error" class="form-error" role="alert">⚠ ${esc(state.tokenError.message)}</p>` : ''}
      <div class="btn-row">
        <button class="btn" data-action="resign">Re-sign with the demo key</button>
        <button class="btn secondary" data-action="tamper">Apply edits, keep old signature (tamper)</button>
        <button class="btn secondary" data-action="reset">Reset</button>
      </div>
      <p class="hint">Re-sign uses the browser session’s signing key for the algorithm in the header. The verifier still uses the separate key selection in Verifier policy. “Apply edits, keep signature” keeps the original signature for comparison.</p>`;
    }
  } else {
    body = renderDiff();
  }

  panel.innerHTML = `
    <h2>1 · Token <span class="tip" title="The compact JWS under inspection.">ⓘ</span></h2>
    <div class="tabs" role="tablist" aria-label="Token views">${tabs}</div>
    <div id="token-view" role="tabpanel" aria-labelledby="token-tab-${state.view}" tabindex="0">${body}</div>
    <p class="notwhat">Not a JWE: this is JWS (signatures), not encryption — contents are readable by anyone. Session keys stay in memory. A copied link for a custom token contains the complete token.</p>`;
  if (state.view === 'decoded' && decoded) {
    // Set editor values directly so HTML parsing cannot change a draft's whitespace.
    panel.querySelector<HTMLTextAreaElement>('#ta-header')!.value =
      state.draftHeader ?? JSON.stringify(decoded.header, null, 2);
    panel.querySelector<HTMLTextAreaElement>('#ta-payload')!.value =
      state.draftPayload ?? JSON.stringify(decoded.claims, null, 2);
  }
}

function renderDiff(): string {
  const base = decodeUnsafe(state.baseToken);
  const cur = decodeUnsafe(state.currentToken);
  if (!base || !cur) return `<p class="hint">Cannot diff — one side does not decode.</p>`;

  const rows: string[] = [];
  const addRows = (section: string, a: Record<string, unknown>, b: Record<string, unknown>) => {
    // Guard against pasted tokens whose header/payload JSON is null/array/scalar.
    a = a && typeof a === 'object' ? a : {};
    b = b && typeof b === 'object' ? b : {};
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of keys) {
      const inA = k in a, inB = k in b;
      const av = JSON.stringify(a[k]);
      const bv = JSON.stringify(b[k]);
      if (inA && inB && av === bv) continue;
      const cls = !inA ? 'added' : !inB ? 'removed' : 'changed';
      rows.push(
        `<tr class="diff-row ${cls}"><td>${section}.${esc(k)}</td><td class="diff-old">${esc(inA ? av : '—')}</td><td class="diff-new">${esc(inB ? bv : '—')}</td></tr>`,
      );
    }
  };
  addRows('header', base.header as Record<string, unknown>, cur.header as Record<string, unknown>);
  addRows('claims', base.claims as Record<string, unknown>, cur.claims as Record<string, unknown>);
  const sigChanged = base.sig !== cur.sig;
  rows.push(
    `<tr class="diff-row ${sigChanged ? 'changed' : ''}"><td>signature</td><td class="diff-old">${sigChanged ? 'changed' : 'same'}</td><td class="diff-new">${cur.sig ? esc(cur.sig.slice(0, 24)) + '…' : '(empty)'}</td></tr>`,
  );

  if (rows.length === 1 && !sigChanged) {
    return `<p class="hint">No differences from the genuine base token yet. Mutate a claim or launch an attack.</p>`;
  }
  return `
    <p class="hint">Differences between the genuine base token and the token under inspection. “I tampered and it still verified” becomes visible here.</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Token differences (scrollable)">
      <table class="diff-table">
        <thead><tr><th>field</th><th>genuine</th><th>current</th></tr></thead>
        <tbody>${rows.join('')}</tbody>
      </table>
    </div>`;
}

// ---- Policy panel --------------------------------------------------------------

function renderPolicyPanel(): void {
  const panel = root.querySelector('#policy-panel')!;
  const focusable = 'button, input, summary, a[href]';
  const focusedIndex = Array.from(panel.querySelectorAll(focusable)).indexOf(document.activeElement!);
  const rulesWereOpen = panel.querySelector('details')?.open ?? false;
  const algs: AlgName[] = ['HS256', 'RS256', 'ES256', 'none'];
  const checks = algs
    .map(
      (a) =>
        `<label><input type="checkbox" data-action="alg" data-alg="${a}" ${state.acceptedAlgs.has(a) ? 'checked' : ''}> ${a}${a === 'none' ? ' ⚠' : ''}</label>`,
    )
    .join('');

  const keyOpts: Array<[HeldKeyId, string]> = [
    ['rsaPublic', 'RSA public key (RS256)'],
    ['hmac', 'HMAC shared secret (HS256)'],
    ['ecPublic', 'EC public key (ES256)'],
  ];
  const radios = keyOpts
    .map(
      ([id, label]) =>
        `<label><input type="radio" name="heldkey" data-action="heldkey" data-key="${id}" ${state.heldKey === id ? 'checked' : ''}> ${label}</label>`,
    )
    .join('');

  panel.innerHTML = `
    <h2>2 · Verifier policy <span class="tip" title="The conceptual heart: the application — not the token — decides what is acceptable.">ⓘ</span></h2>
    <p class="hint">${
      state.mode === 'correct'
        ? `The <strong>Hardened demo</strong> verifier checks the claimed <code>alg</code> against the application’s allowlist and matches it to a configured key. The key’s type determines the signature routine.`
        : `The <strong>Vulnerable</strong> verifier ignores the policy below: it reads the token's <code>alg</code> to choose its routine and never consults this allowlist. Switch to the hardened demo to see the policy actually enforced.`
    }</p>

    <fieldset id="alg-fieldset" class="${state.flashPolicy ? 'flash' : ''}">
      <legend>Accepted algorithms (required allowlist — empty = accept nothing)</legend>
      <div class="checks">${checks}</div>
    </fieldset>
    <p class="hint" role="note"><strong><code>none</code> is an unsecured JWS.</strong> The checkbox lets you explore the failure mode; this global allowlist cannot model a safe exception for one specific object or operation. Leave <code>none</code> off for ordinary JWT verification. <a href="https://datatracker.ietf.org/doc/html/draft-ietf-jose-deprecate-none-rsa15-08#section-5" target="_blank" rel="noopener noreferrer">JOSE deprecation draft-08 §5 (November 1, 2026)</a> was approved by the IESG on November 6 but is awaiting RFC publication. It calls for <code>none</code> to be disabled by default and any necessary exception scoped to specific objects or operations.</p>

    <fieldset>
      <legend>Key the verifier holds</legend>
      <div class="radios">${radios}</div>
      <p class="hint">This exercise uses the one verification key selected here. Applications with several configured candidates may use <code>kid</code> as a key-selection hint. The application must independently bind a trusted issuer to the verification key.</p>
      <p class="hint">The hardened demo uses the local key selected here. This workbench ignores token-supplied key URLs (<code>jku</code> and <code>x5u</code>). <a href="https://www.rfc-editor.org/rfc/rfc8725.html#section-3.10">RFC 8725 §3.10</a> explains how to handle untrusted key-location hints in deployed applications.</p>
    </fieldset>

    <fieldset>
      <legend>Verifier implementation</legend>
      <div class="mode-toggle">
        <div class="seg" role="group" aria-label="Verifier mode">
          <button data-action="mode" data-mode="correct" aria-pressed="${state.mode === 'correct'}">✓ Hardened demo</button>
          <button data-action="mode" data-mode="vulnerable" aria-pressed="${state.mode === 'vulnerable'}">⚠ Vulnerable</button>
        </div>
        <span class="hint" style="margin:0">Flip this and re-run the same token — that's the “aha”.</span>
      </div>
      <div class="vuln-warning ${state.mode === 'vulnerable' ? 'on' : ''}">
        ⚠ This is the DELIBERATELY BROKEN verifier. It picks its routine from the token's <code>alg</code> and will use a public key as an HMAC secret. Never ship this.
      </div>
    </fieldset>

    <div class="btn-row">
      <button class="btn" data-action="verify" ${hasDrafts() ? 'disabled' : ''}>Verify this token ▶</button>
    </div>

    <details class="defense-rules" ${rulesWereOpen ? 'open' : ''}>
      <summary>Real-world defense rules (what these invariants mean in production)</summary>
      <ol>
        <li><strong>Never derive accepted algorithms from the token header.</strong> The application supplies the allowlist; the token does not get to name its own algorithm.</li>
        <li><strong>Bind each key to one algorithm and enforce that binding whenever the key is used.</strong> An RSA public key must never be reachable from an HMAC code path — enforce it with types, not discipline.</li>
        <li><strong>Disable <code>none</code> by default.</strong> Only an explicitly required unsecured JWS for a specific object or operation may be considered; do not enable it globally. This demo's checkbox is for teaching, not a production exception policy.</li>
        <li><strong>Reject before claims are trusted.</strong> Validate the signature first; check <code>exp</code>/<code>nbf</code> separately and never conflate "valid signature" with "valid token".</li>
      </ol>
      <p class="hint"><strong>Audience example.</strong> The library’s catalog token may have a valid signature, but the renewals service must reject it if its audience names only the catalog. That check belongs to the relying service and is outside this lab’s verdict. <a href="https://www.rfc-editor.org/rfc/rfc8725.html#section-3.9">RFC 8725 §3.9</a>.</p>
    </details>

    <p class="notwhat">Not in scope: brute-forcing the HS256 secret. That's password strength, not a JWT structural flaw.</p>`;

  if (focusedIndex >= 0) {
    panel.querySelectorAll<HTMLElement>(focusable)[focusedIndex]?.focus({ preventScroll: true });
  }

  if (state.flashPolicy) {
    state.flashPolicy = false; // one-shot
  }
}

// ---- Result panel --------------------------------------------------------------

function pill(label: string, status: 'valid' | 'invalid' | 'not-checked'): string {
  const cls = status === 'valid' ? 'valid' : status === 'invalid' ? 'invalid' : 'notchecked';
  const icon = status === 'valid' ? '✓ ' : status === 'invalid' ? '⚠ ' : '· ';
  return `<span class="status-row"><span class="k">${label}</span><span class="pill ${cls}">${icon}${status}</span></span>`;
}

function bannerParts(r: VerifyResult): { cls: string; icon: string; headline: string } {
  // Colour tracks SYSTEM INTEGRITY, not the raw accept/reject.
  //
  // Limit the success headline to the signature and the lab's time-claim policy.
  // The distinct unsecured and deliberately vulnerable outcomes below report
  // which checks were skipped.
  if (r.systemIntegrity === 'fooled' && r.decision === 'accept') {
    if (r.fooledBy === 'allowlist-bypass') {
      return { cls: 'forged', icon: '⚠', headline: 'ACCEPTED OUTSIDE THE POLICY ALLOWLIST' };
    }
    return { cls: 'forged', icon: '⚠', headline: 'FORGED TOKEN ACCEPTED' };
  }
  if (r.decision === 'accept') {
    if (r.signature === 'not-checked') {
      return { cls: 'forged', icon: '⚠', headline: 'ACCEPTED UNSECURED — NO SIGNATURE WAS CHECKED' };
    }
    return { cls: 'valid', icon: '✓', headline: 'Signature verified and time-claim policy passed' };
  }
  return state.explanation
    ? { cls: 'rejected', icon: '✓', headline: 'REJECTED AS EXPECTED' }
    : { cls: 'rejected', icon: '✗', headline: 'Rejected' };
}

function traceIcon(status: TraceStep['status']): string {
  return status === 'pass' ? '✓' : status === 'fail' ? '✗' : status === 'skip' ? '·' : '•';
}

function renderTrace(trace: TraceStep[]): string {
  if (!trace || trace.length === 0) return '';
  const rows = trace
    .map(
      (s) => `
      <li class="trace-step ${s.status}${s.decisive ? ' decisive' : ''}">
        <span class="trace-icon" aria-hidden="true">${traceIcon(s.status)}</span>
        <span class="trace-body">
          <span class="trace-label">${esc(s.label)}${s.decisive ? ' <span class="trace-tag">← decided here</span>' : ''}</span>
          <span class="trace-detail">${esc(s.detail)}</span>
        </span>
      </li>`,
    )
    .join('');
  return `<div class="trace"><h3>Decision trace <span class="hint" style="margin:0">(token alg → policy → key type → signature → claims)</span></h3><ol class="trace-list">${rows}</ol></div>`;
}

function causalBlock(): string {
  if (!state.explanation) return '';
  const ex = state.explanation;
  return `
    <div class="causal">
      <h3>${esc(ex.title)} — causal chain</h3>
      <div class="chain">${esc(ex.whyItPassed)}</div>
      <ul>
        <li><strong>Verifier mistake:</strong> ${esc(ex.verifierMistake)}</li>
        <li><strong>Hardened demo verifier defends by:</strong> ${esc(ex.correctDefense)}</li>
        ${(ex.detail ?? []).map((d) => `<li><code>${esc(d)}</code></li>`).join('')}
      </ul>
    </div>`;
}

function renderResultColumn(r: VerifyResult, title: string): string {
  const b = bannerParts(r);
  return `
    <div class="result-col">
      <h3 class="col-title">${esc(title)}</h3>
      <div class="banner ${b.cls}">
        <div class="icon" aria-hidden="true">${b.icon}</div>
        <div><p class="headline">${esc(b.headline)}</p><p class="reason">${esc(r.reason)}</p></div>
      </div>
      <div class="status-rows">
        ${pill('Signature', r.signature)}
        ${pill('Time claims (exp, nbf, iat)', r.claims)}
        <div class="status-row"><span class="k">Claimed alg</span><span>${esc(String(r.claimedAlg ?? '—'))}</span></div>
        ${r.invariantTriggered ? `<div class="status-row"><span class="k">Invariant</span><span>${esc(r.invariantTriggered)}</span></div>` : ''}
      </div>
      ${renderTrace(r.trace)}
    </div>`;
}

/** Plain-text summary suitable for a slide, classroom note, or bug report. */
function buildSummary(): string {
  const r = state.result;
  if (!r) return '';
  const lines: string[] = ['JWT Forge — what just happened'];
  if (state.explanation) lines.push(`Scenario: ${state.explanation.title}`);
  lines.push(verificationTimeNote(r.checkedAt));
  lines.push(timePolicyNote);
  lines.push(`Token claimed alg: ${r.claimedAlg ?? '—'}`);
  if (state.compareResults) {
    const c = state.compareResults.correct;
    const v = state.compareResults.vulnerable;
    lines.push(`${hardenedVerifierLabel}: ${c.decision.toUpperCase()} — ${c.reason}`);
    lines.push(`Vulnerable verifier: ${v.decision.toUpperCase()}${v.systemIntegrity === 'fooled' ? ' (FOOLED)' : ''} — ${v.reason}`);
    if (c.claimDetail) lines.push(`Hardened demo time-claim policy: ${c.claimDetail}`);
    if (v.claimDetail) lines.push(`Vulnerable verifier time-claim policy: ${v.claimDetail}`);
  } else {
    lines.push(`Verifier: ${state.mode === 'correct' ? hardenedVerifierLabel : 'Vulnerable verifier'}`);
    lines.push(`Decision: ${r.decision.toUpperCase()}${r.systemIntegrity === 'fooled' ? ' (FOOLED)' : ''}`);
    lines.push(`Signature: ${r.signature}; Time claims (exp, nbf, iat): ${r.claims}`);
    lines.push(`Reason: ${r.reason}`);
    if (r.claimDetail) lines.push(`Time-claim policy: ${r.claimDetail}`);
    if (r.invariantTriggered) lines.push(`Invariant: ${r.invariantTriggered}`);
  }
  if (state.explanation) lines.push(`Why: ${state.explanation.whyItPassed}`);
  lines.push(verifierScope);
  return lines.join('\n');
}

function verificationTimeNote(checkedAt: number): string {
  return `Checked at ${checkedAt} seconds since the Unix epoch. Verify again to update this result.`;
}

function renderShareButton(): string {
  if (state.scenario !== 'token') {
    return '<button class="btn secondary" data-action="share">🔗 Copy share link</button>';
  }
  return '<button class="btn secondary" data-action="share" aria-describedby="share-note">Copy link with this token</button>';
}

function renderShareNote(): string {
  const tokenNote = state.scenario === 'token'
    ? '<p class="hint" id="share-note">This link contains the complete token, including its readable claims. Anyone with the link can recover those contents. Share only invented data.</p>'
    : '';
  return `${tokenNote}<p class="hint" id="share-status" role="status"></p>`;
}

function renderResultPanel(verification: 'idle' | 'checking' | 'unavailable' = 'idle'): void {
  const scopeNote = `<p class="hint">${verifierScope}</p>`;
  const panel = root.querySelector('#result-content')!;
  const heading = root.querySelector('#result-heading')!;
  // Keep the live region mounted while the detailed result is replaced.
  const announcement = root.querySelector('#result-status')!;
  const r = state.result;
  heading.textContent = r && state.compareResults ? '3 · Result — side by side' : '3 · Result';
  if (!r) {
    const hint = verification === 'checking'
      ? 'Checking the current token and policy…'
      : verification === 'unavailable'
        ? 'Verification could not finish. No result is available for this check. Press “Verify this token” to retry.'
        : hasDrafts()
          ? 'Draft edits are unverified. In the decoded view, re-sign or apply the edits to check them, or reset the token.'
          : 'Set a policy and press “Verify this token”.';
    announcement.textContent = hint;
    panel.innerHTML = `${scopeNote}<p class="hint">${hint}</p>`;
    return;
  }
  const timeNote = `<p class="hint" id="verification-time">${esc(verificationTimeNote(r.checkedAt))}</p><p class="hint" id="verification-time-policy">${esc(timePolicyNote)}</p>`;

  if (state.compareResults) {
    const { correct, vulnerable } = state.compareResults;
    const srSummary = `${hardenedVerifierLabel} ${correct.decision}s; Vulnerable verifier ${vulnerable.decision}s${vulnerable.systemIntegrity === 'fooled' ? ' and is fooled' : ''}.`;
    announcement.textContent = srSummary;
    panel.innerHTML = `
      ${scopeNote}${timeNote}
      <p class="hint">Same token, same policy, both verifiers. The difference is entirely in the implementation.</p>
      <div class="compare-grid">
        ${renderResultColumn(correct, `✓ ${hardenedVerifierLabel}`)}
        ${renderResultColumn(vulnerable, '⚠ Vulnerable verifier')}
      </div>
      ${causalBlock()}
      <div class="btn-row">
        <button class="btn secondary" data-action="compare-off">← Back to single verifier</button>
        <button class="btn secondary" data-action="copy-summary">Copy summary</button>
        ${renderShareButton()}
      </div>
      <p class="hint" id="summary-copy-status" role="status"></p>
      ${renderShareNote()}`;
    return;
  }

  const b = bannerParts(r);
  const invariantLine = r.invariantTriggered
    ? `<div class="status-row"><span class="k">Invariant that caught it</span><span>${esc(r.invariantTriggered)}</span></div>`
    : '';
  const contrastMode = state.mode === 'correct' ? 'vulnerable' : 'correct';
  const contrastLabel =
    contrastMode === 'correct' ? '▶ Now try the hardened demo verifier' : '▶ Now try the Vulnerable verifier';

  announcement.textContent = `${b.headline}. ${r.reason}`;
  panel.innerHTML = `
    ${scopeNote}${timeNote}
    <div class="banner ${b.cls}">
      <div class="icon" aria-hidden="true">${b.icon}</div>
      <div>
        <p class="headline">${esc(b.headline)}</p>
        <p class="reason">${esc(r.reason)}</p>
      </div>
    </div>
    <div class="status-rows">
      ${pill('Signature check', r.signature)}
      ${pill('Time claims (exp, nbf, iat)', r.claims)}
      ${r.claimDetail ? `<div class="status-row"><span class="k">Claim detail</span><span>${esc(r.claimDetail)}</span></div>` : ''}
      <div class="status-row"><span class="k">Verifier mode</span><span>${state.mode === 'correct' ? '✓ Hardened demo' : '⚠ Vulnerable'}</span></div>
      <div class="status-row"><span class="k">Token claimed alg</span><span>${esc(String(r.claimedAlg ?? '—'))}</span></div>
      ${invariantLine}
    </div>
    ${renderTrace(r.trace)}
    ${causalBlock()}
    <div class="btn-row">
      <button class="btn contrast" data-action="contrast" data-mode="${contrastMode}">${contrastLabel}</button>
      <button class="btn secondary" data-action="compare-on">⇄ Compare both side by side</button>
      <button class="btn secondary" data-action="copy-summary">Copy summary</button>
      ${renderShareButton()}
    </div>
    <p class="hint" id="summary-copy-status" role="status"></p>
    ${renderShareNote()}`;
}

// ---- Attacks -------------------------------------------------------------------

async function launchAttack(which: 'none' | 'confusion' | 'tamper'): Promise<void> {
  // Each attack scripts both the mutation AND a realistic verifier state, then we run
  // the Vulnerable verifier first so the contrast button reveals the Correct rejection.
  if (which === 'none') {
    const r = attackAlgNone(state.baseToken);
    state.currentToken = r.forgedToken;
    state.explanation = r.explanation;
    // Realistic app policy: it only ever intended RS256. `none` is NOT allowlisted.
    state.acceptedAlgs = new Set<AlgName>(['RS256']);
    state.heldKey = 'rsaPublic';
  } else if (which === 'confusion') {
    const r = await attackKeyConfusion(state.baseToken, state.keys.rsaPublicKeyPem);
    state.currentToken = r.forgedToken;
    state.explanation = r.explanation;
    state.acceptedAlgs = new Set<AlgName>(['RS256']);
    state.heldKey = 'rsaPublic';
  } else {
    const r = attackSilentTamper(state.baseToken);
    state.currentToken = r.forgedToken;
    state.explanation = r.explanation;
    state.acceptedAlgs = new Set<AlgName>(['RS256']);
    state.heldKey = 'rsaPublic';
  }
  state.scenario = which;
  state.mode = 'vulnerable';
  state.view = 'decoded';
  state.compare = false;
  clearDrafts();
  renderTokenPanel();
  await runVerification();
  const rp = root.querySelector('#result-panel') as HTMLElement | null;
  if (rp && typeof rp.scrollIntoView === 'function') {
    rp.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'nearest' });
  }
}

// ---- Token mutation actions ----------------------------------------------------

function signingKeyForAlg(alg: AlgName): SigningKey | null {
  switch (alg) {
    case 'HS256': return state.keys.hmac;
    case 'RS256': return state.keys.rsaPrivate;
    case 'ES256': return state.keys.ecPrivate;
    case 'none': return null;
  }
}

async function resign(): Promise<void> {
  const headerTa = root.querySelector<HTMLTextAreaElement>('#ta-header');
  const payloadTa = root.querySelector<HTMLTextAreaElement>('#ta-payload');
  if (!headerTa || !payloadTa) return;
  let header: unknown, claims: unknown;
  const rejectDraft = (message: string, fieldId: DraftFieldId): void => {
    state.tokenError = { message, field: fieldId };
    renderTokenPanel();
    root.querySelector<HTMLTextAreaElement>(`#${fieldId}`)?.focus();
  };
  try {
    header = JSON.parse(headerTa.value);
  } catch {
    rejectDraft('Header or payload is not valid JSON. Check the header.', 'ta-header');
    return;
  }
  try {
    claims = JSON.parse(payloadTa.value);
  } catch {
    rejectDraft('Header or payload is not valid JSON. Check the payload.', 'ta-payload');
    return;
  }
  if (!isJsonObject(header)) {
    rejectDraft('The header must be a JSON object.', 'ta-header');
    return;
  }
  if (!isJsonObject(claims)) {
    rejectDraft('The payload claims must be a JSON object.', 'ta-payload');
    return;
  }
  if ('b64' in header) {
    rejectDraft(unsupportedB64, 'ta-header');
    return;
  }
  if (!isAlgName(header.alg)) {
    rejectDraft('Choose a signing algorithm supported by this lab: HS256, RS256, or ES256.', 'ta-header');
    return;
  }
  const key = signingKeyForAlg(header.alg);
  if (!key) {
    rejectDraft('alg:none has no signing key — use an attack launcher to build an unsecured token.', 'ta-header');
    return;
  }
  // Policy edits affect verification. Only new draft text, a replacement token,
  // or another signing request should discard this signature.
  const revision = ++signingRevision;
  const signed = await sign({ ...header, alg: header.alg }, claims, key).catch(() => null);
  if (revision !== signingRevision) return;
  const resignSelector = '[data-action="resign"]';
  const resignButton = root.querySelector<HTMLButtonElement>(resignSelector);
  const restoreFocus = resignButton !== null && document.activeElement === resignButton;

  if (signed === null) {
    state.tokenError = { message: 'No new token was signed. Your edits are still here. Try Re-sign again.' };
  } else {
    state.currentToken = signed;
    state.explanation = undefined;
    state.scenario = 'token';
    clearDrafts();
  }
  renderTokenPanel();
  if (restoreFocus) root.querySelector<HTMLButtonElement>(resignSelector)?.focus();
  if (signed !== null) await runVerification();
}

function tamper(): void {
  const headerTa = root.querySelector<HTMLTextAreaElement>('#ta-header');
  const payloadTa = root.querySelector<HTMLTextAreaElement>('#ta-payload');
  if (!headerTa || !payloadTa) return;
  let header: unknown, claims: unknown;
  try {
    header = JSON.parse(headerTa.value);
    claims = JSON.parse(payloadTa.value);
  } catch {
    state.tokenError = { message: 'Header or payload is not valid JSON.' };
    renderTokenPanel();
    return;
  }
  const oldSig = state.currentToken.split('.')[2] ?? '';
  state.currentToken = `${base64urlEncodeString(JSON.stringify(header))}.${base64urlEncodeString(JSON.stringify(claims))}.${oldSig}`;
  state.scenario = 'token';
  clearDrafts();
  state.explanation = {
    title: 'manual tamper',
    claimedAlg: (header as JwtHeader).alg,
    verifierMistake: 'none — edits were applied without re-signing',
    whyItPassed: 'edited payload  →  signature unchanged  →  signature no longer matches content  →  rejected',
    correctDefense: 'the signature is recomputed over header.payload and no longer matches',
  };
  renderTokenPanel();
  void runVerification();
}

// ---- Guided lesson tour --------------------------------------------------------

interface TourStep {
  title: string;
  body: string;
  /** Mutate state to set up this step (token, mode, policy, compare). */
  setup: () => void | Promise<void>;
}

function setForgeryScene(scenario: ScenarioCode): void {
  state.acceptedAlgs = new Set<AlgName>(['RS256']);
  state.heldKey = 'rsaPublic';
  state.compare = false;
  state.view = 'decoded';
  state.scenario = scenario;
}

const tourSteps: TourStep[] = [
  {
    title: 'Start with a genuine, signed token',
    body: 'This RS256 token was signed with the real private key. The hardened demo verifier accepts its signature and time claims. The application still needs to check issuer, audience and how the token may be used.',
    setup: () => {
      state.currentToken = state.baseToken;
      state.explanation = undefined;
      setForgeryScene('genuine');
      state.mode = 'correct';
    },
  },
  {
    title: 'Lesson 1 — tampering without a bug fails',
    body: 'We change a claim to admin:true but keep the old signature. Even the Vulnerable verifier rejects it: the signature is bound to the original content. No structural flaw, no forgery.',
    setup: () => {
      const r = attackSilentTamper(state.baseToken);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      setForgeryScene('tamper');
      state.mode = 'vulnerable';
    },
  },
  {
    title: 'Lesson 2 — alg:none, against the Vulnerable verifier',
    body: 'Strip the signature and set alg:none. The Vulnerable verifier reads the alg from the token, picks the "none" routine, and checks no signature at all → FORGED TOKEN ACCEPTED (red).',
    setup: () => {
      const r = attackAlgNone(state.baseToken);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      setForgeryScene('none');
      state.mode = 'vulnerable';
    },
  },
  {
    title: 'Lesson 2 — same token, the hardened demo verifier',
    body: 'Identical token. The hardened demo verifier checks its allowlist first: "none" is not on it, so it never even chooses a routine. REJECTED AS EXPECTED (green). The trace shows exactly where it stops.',
    setup: () => {
      const r = attackAlgNone(state.baseToken);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      setForgeryScene('none');
      state.mode = 'correct';
    },
  },
  {
    title: 'Lesson 3 — RS/HS confusion, against the Vulnerable verifier',
    body: 'Re-sign with HS256, using the RSA PUBLIC key (a value anyone can read) as the HMAC secret. The Vulnerable verifier runs HMAC with that same public key → accepted (red).',
    setup: async () => {
      const r = await attackKeyConfusion(state.baseToken, state.keys.rsaPublicKeyPem);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      setForgeryScene('confusion');
      state.mode = 'vulnerable';
    },
  },
  {
    title: 'Lesson 3 — same token, the hardened demo verifier',
    body: 'The hardened demo verifier expects RS256 and holds an RsaPublicKey. HS256 is not allowlisted, and an RSA public key is type-incompatible with the HMAC path — confusion is literally unrepresentable. Rejected (green).',
    setup: async () => {
      const r = await attackKeyConfusion(state.baseToken, state.keys.rsaPublicKeyPem);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      setForgeryScene('confusion');
      state.mode = 'correct';
    },
  },
  {
    title: 'Lesson 4 — the defense is policy + key binding',
    body: 'Same forged token, both verifiers side by side. The only difference is the implementation: the Correct one never lets the attacker-controlled header choose the algorithm or the key. That single rule defeats both attacks.',
    setup: async () => {
      const r = await attackKeyConfusion(state.baseToken, state.keys.rsaPublicKeyPem);
      state.currentToken = r.forgedToken;
      state.explanation = r.explanation;
      setForgeryScene('confusion');
      state.compare = true;
    },
  },
];

async function applyTourStep(index: number): Promise<void> {
  if (index < 0 || index >= tourSteps.length) return;
  state.tourIndex = index;
  await tourSteps[index].setup();
  clearDrafts();
  renderTour();
  renderTokenPanel();
  await runVerification();
  const tourEl = root.querySelector('#tour') as HTMLElement | null;
  if (tourEl && typeof tourEl.scrollIntoView === 'function') {
    tourEl.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'nearest' });
  }
}

function renderTour(): void {
  const el = root.querySelector('#tour')!;
  if (state.tourIndex === undefined) {
    el.innerHTML = `
      <h2>Guided tour <span class="hint" style="margin:0">— 7 steps, ~90 seconds</span></h2>
      <p class="hint">New to JWTs? Walk the core lesson: genuine token → forge → vulnerable accepts → correct rejects.</p>
      <div class="btn-row"><button class="btn" data-action="tour-start">▶ Start guided tour</button></div>`;
    return;
  }
  const i = state.tourIndex;
  const step = tourSteps[i];
  const isLast = i === tourSteps.length - 1;
  el.innerHTML = `
    <h2>Guided tour <span class="hint" style="margin:0">— step ${i + 1} of ${tourSteps.length}</span></h2>
    <div class="tour-step" role="status" aria-live="polite">
      <h3>${esc(step.title)}</h3>
      <p>${esc(step.body)}</p>
    </div>
    <div class="tour-progress" aria-hidden="true">${tourSteps
      .map((_, n) => `<span class="dot ${n === i ? 'on' : n < i ? 'done' : ''}"></span>`)
      .join('')}</div>
    <div class="btn-row">
      <button class="btn secondary" data-action="tour-prev" ${i === 0 ? 'disabled' : ''}>← Previous</button>
      <button class="btn" data-action="tour-next">${isLast ? 'Finish ✓' : 'Next →'}</button>
      <button class="btn secondary" data-action="tour-exit">Exit tour</button>
    </div>`;
}

// ---- Event wiring --------------------------------------------------------------

let clipboardWritePending = false;

async function copyToClipboard(text: string, status: HTMLElement, label: 'Link' | 'Token' | 'Summary'): Promise<void> {
  if (clipboardWritePending) {
    status.textContent = 'A clipboard copy is still in progress. Try again when it finishes.';
    return;
  }

  clipboardWritePending = true;
  status.textContent = '';
  try {
    await navigator.clipboard.writeText(text);
    status.textContent = `${label} copied.`;
  } catch {
    status.textContent = `Clipboard unavailable. The ${label.toLowerCase()} was not copied.`;
  } finally {
    clipboardWritePending = false;
  }
}

function selectTokenView(view: TokenView): void {
  state.view = view;
  renderTokenPanel();
  root.querySelector<HTMLElement>(`#token-tab-${view}`)!.focus();
}

function onTokenViewKeyDown(event: KeyboardEvent): void {
  const tab = (event.target as HTMLElement).closest<HTMLElement>('[role="tab"][data-view]');
  if (!tab) return;
  const current = VIEWS.indexOf(tab.dataset.view as TokenView);
  if (current === -1) return;
  const count = VIEWS.length;
  let next: number;
  switch (event.key) {
    case 'ArrowLeft': next = (current - 1 + count) % count; break;
    case 'ArrowRight': next = (current + 1) % count; break;
    case 'Home': next = 0; break;
    case 'End': next = count - 1; break;
    default: return;
  }
  event.preventDefault();
  selectTokenView(VIEWS[next]!);
}

function onClick(e: MouseEvent): void {
  const target = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
  if (!target) return;
  const action = target.dataset.action;

  switch (action) {
    case 'view':
      selectTokenView(target.dataset.view as TokenView);
      break;
    case 'copy': {
      const status = root.querySelector<HTMLElement>('#token-copy-status');
      if (status) void copyToClipboard(state.currentToken, status, 'Token');
      break;
    }
    case 'paste-toggle': {
      const area = root.querySelector<HTMLElement>('#paste-area');
      if (area) {
        area.hidden = !area.hidden;
        target.setAttribute('aria-expanded', String(!area.hidden));
      }
      break;
    }
    case 'paste-apply': {
      const input = root.querySelector<HTMLTextAreaElement>('#paste-input')!;
      const token = input.value.trim();
      if (!token) {
        input.setAttribute('aria-invalid', 'true');
        root.querySelector('#paste-error')!.textContent = 'Enter a compact JWS before inspecting it.';
        input.focus();
        break;
      }
      state.currentToken = token;
      state.explanation = undefined;
      state.scenario = 'token';
      clearDrafts();
      renderTokenPanel();
      root.querySelector<HTMLElement>('#result-heading')!.focus();
      void runVerification();
      break;
    }
    case 'reset': {
      const hadFocus = document.activeElement === target;
      state.currentToken = state.baseToken;
      state.explanation = undefined;
      state.scenario = 'genuine';
      clearDrafts();
      renderTokenPanel();
      if (hadFocus) {
        root.querySelector<HTMLElement>('#token-panel [data-action="reset"]')?.focus({ preventScroll: true });
      }
      void runVerification();
      break;
    }
    case 'resign':
      void resign();
      break;
    case 'tamper':
      tamper();
      break;
    case 'alg': {
      const a = target.dataset.alg as AlgName;
      const cb = target as HTMLInputElement;
      if (cb.checked) state.acceptedAlgs.add(a);
      else state.acceptedAlgs.delete(a);
      void runVerification();
      break;
    }
    case 'heldkey':
      state.heldKey = target.dataset.key as HeldKeyId;
      void runVerification();
      break;
    case 'mode':
      state.mode = target.dataset.mode as 'correct' | 'vulnerable';
      void runVerification();
      break;
    case 'contrast':
      state.mode = target.dataset.mode as 'correct' | 'vulnerable';
      void runVerification();
      break;
    case 'compare-on':
      state.compare = true;
      void runVerification();
      break;
    case 'compare-off':
      state.compare = false;
      void runVerification();
      break;
    case 'copy-summary': {
      const status = root.querySelector<HTMLElement>('#summary-copy-status');
      if (status) void copyToClipboard(buildSummary(), status, 'Summary');
      break;
    }
    case 'share': {
      const status = root.querySelector<HTMLElement>('#share-status');
      if (!status) break;
      const url = buildShareUrl();
      if (state.scenario !== 'token') {
        try {
          location.hash = new URL(url).hash;
        } catch {
          /* hash assignment can throw in non-browser test envs; ignore */
        }
      }
      void copyToClipboard(url, status, 'Link');
      break;
    }
    case 'verify':
      void runVerification();
      break;
    case 'attack-none':
      void launchAttack('none');
      break;
    case 'attack-confusion':
      void launchAttack('confusion');
      break;
    case 'attack-tamper':
      void launchAttack('tamper');
      break;
    case 'tour-start':
      void applyTourStep(0);
      break;
    case 'tour-prev':
      void applyTourStep((state.tourIndex ?? 0) - 1);
      break;
    case 'tour-next':
      if (state.tourIndex !== undefined && state.tourIndex >= tourSteps.length - 1) {
        state.tourIndex = undefined;
        renderTour();
      } else {
        void applyTourStep((state.tourIndex ?? -1) + 1);
      }
      break;
    case 'tour-exit':
      state.tourIndex = undefined;
      renderTour();
      break;
  }
}

/** Capture in-progress JSON edits so switching token tabs doesn't discard them. */
function onInput(e: Event): void {
  const t = e.target as HTMLElement;
  if (t.id === 'paste-input') {
    t.removeAttribute('aria-invalid');
    root.querySelector('#paste-error')!.textContent = '';
    return;
  }
  const wasEditing = hasDrafts();
  if (t.id === 'ta-header') state.draftHeader = (t as HTMLTextAreaElement).value;
  else if (t.id === 'ta-payload') state.draftPayload = (t as HTMLTextAreaElement).value;
  else return;

  if (state.tokenError && (!state.tokenError.field || state.tokenError.field === t.id)) {
    state.tokenError = undefined;
    t.removeAttribute('aria-invalid');
    t.removeAttribute('aria-describedby');
    root.querySelector('#decoded-token-error')?.remove();
  }

  ++verificationRevision;
  ++signingRevision;
  if (wasEditing) return;
  state.flashPolicy = false;
  state.result = undefined;
  state.compareResults = undefined;
  state.explanation = undefined;
  renderPolicyPanel();
  renderResultPanel();
}

// ---- Bootstrap -----------------------------------------------------------------

export async function mountApp(el: HTMLElement): Promise<void> {
  root = el;
  el.innerHTML = `
    <main class="lab">
      <header class="cl-hero">
        <div class="cl-hero-main">
          <h1 class="cl-hero-title">JWT Forge</h1>
          <p class="cl-hero-sub">JWS/JWT · alg:none · RS/HS confusion</p>
          <p class="cl-hero-desc">Decode a token, swap its <code>alg</code>, and run the two classic structural forgeries against a hardened demo verifier and a deliberately Vulnerable one, side by side.</p>
          <p class="cl-hero-desc"><strong>Teaching demo, not a production JWT library. Real signatures and deliberately vulnerable verification paths; use only invented tokens and data.</strong></p>
        </div>
        <aside class="cl-hero-why" aria-label="Why it matters">
          <span class="cl-hero-why-label">WHY IT MATTERS</span>
          <p class="cl-hero-why-text">A signature authenticates the token under the selected key. The application must also bind that key to a trusted issuer and check the intended audience before using the claims.</p>
        </aside>
      </header>
      <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>
      <nav class="exhibit-strip" aria-label="Exhibits">
        <ol role="list">
          <li><a class="exhibit-strip-item" href="#tour"><span class="exhibit-strip-num" aria-hidden="true">01</span> Guided tour</a></li>
          <li><a class="exhibit-strip-item" href="#token-panel"><span class="exhibit-strip-num" aria-hidden="true">02</span> Token</a></li>
          <li><a class="exhibit-strip-item" href="#policy-panel"><span class="exhibit-strip-num" aria-hidden="true">03</span> Verifier policy</a></li>
          <li><a class="exhibit-strip-item" href="#result-panel"><span class="exhibit-strip-num" aria-hidden="true">04</span> Result</a></li>
          <li><a class="exhibit-strip-item" href="#attacks"><span class="exhibit-strip-num" aria-hidden="true">05</span> Attack launchers</a></li>
          <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">06</span> Challenge</a></li>
        </ol>
      </nav>
      <p id="startup-status" class="hint" role="status" aria-atomic="true">Preparing a classroom signing key and sample token…</p>
      <section class="panel" id="tour"></section>
      <section class="panel" id="token-panel"></section>
      <p class="hint" id="token-format-note">This lab reads compact JWS with an inline base64url-encoded JSON payload. JWS JSON serialization, detached payloads and unencoded payloads are outside this lab. Use unique names in the header and claims. The parser keeps the last value for a repeated name. This lab rejects any crit header and the b64 header extension.</p>
      <section class="panel" id="policy-panel"></section>
      <section class="panel" id="result-panel" aria-labelledby="result-heading">
        <h2 id="result-heading" tabindex="-1">3 · Result</h2>
        <p id="result-status" class="sr-only" role="status" aria-atomic="true"></p>
        <div id="result-content"></div>
      </section>
      <section class="panel" id="attacks" inert>
        <h2>Attack launchers</h2>
        <p class="hint">Each scripts the forgery and a realistic verifier state, runs the Vulnerable verifier,
          then offers a one-click switch to the hardened demo verifier.</p>
        <div class="launchers">
          <div class="launcher-card">
            <h3>alg:none</h3>
            <p>Strip the signature, set <code>alg:none</code>, escalate <code>admin:true</code>.</p>
            <button class="btn" data-action="attack-none">Launch alg:none</button>
          </div>
          <div class="launcher-card">
            <h3>Key confusion (RS→HS)</h3>
            <p>Re-sign with HS256 using the RSA <em>public</em> key as the MAC secret.</p>
            <button class="btn" data-action="attack-confusion">Launch key confusion</button>
          </div>
          <div class="launcher-card">
            <h3>Silent tamper (control)</h3>
            <p>Edit a claim, keep the old signature. Should fail everywhere.</p>
            <button class="btn" data-action="attack-tamper">Launch silent tamper</button>
          </div>
        </div>
      </section>
    </main>`;

  const startup = el.querySelector<HTMLElement>('#startup-status')!;
  let keys: SessionKeys;
  let baseToken: string;
  try {
    keys = await generateSessionKeys();
    const nowSec = Math.floor(Date.now() / 1000);
    baseToken = await sign(
      {},
      { sub: 'user-123', name: 'Ada Lovelace', admin: false, iat: nowSec - 60, exp: nowSec + 3600 },
      keys.rsaPrivate,
    );
  } catch {
    startup.textContent = 'The browser could not prepare the classroom signing key or sample token. No token or verification result is available. Open the HTTPS lesson in a browser with Web Crypto and reload to retry.';
    return;
  }

  state = {
    keys,
    baseToken,
    currentToken: baseToken,
    view: 'decoded',
    acceptedAlgs: new Set<AlgName>(['RS256']),
    heldKey: 'rsaPublic',
    mode: 'correct',
    flashPolicy: false,
    compare: false,
    scenario: 'genuine',
  };

  // Restore a shared scenario from the URL hash, if present (#s=<base64url>).
  const shared = readScenarioHash();
  if (shared) {
    try {
      await applyScenario(shared);
    } catch {
      /* malformed link → fall back to the default genuine scenario */
    }
  }

  el.addEventListener('click', onClick);
  el.addEventListener('input', onInput);
  el.addEventListener('keydown', onTokenViewKeyDown);
  el.querySelector('#attacks')!.removeAttribute('inert');
  startup.hidden = true;
  renderTour();
  renderTokenPanel();
  renderPolicyPanel();
  await runVerification();
}
